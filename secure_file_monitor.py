import argparse
import hashlib
import json
import logging
import os
import stat
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Deque, Dict, Iterable, List, Optional, Tuple

import psutil

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except Exception:  # pragma: no cover
    FileSystemEventHandler = object  # type: ignore[assignment]
    Observer = None  # type: ignore[assignment]


APP_DIR = Path(".local_defense")
PERMISSION_FILE = APP_DIR / "permissions.json"
ALERTS_FILE = APP_DIR / "alerts.jsonl"
AUDIT_LOG = APP_DIR / "audit.log"

SENSITIVE_BLOCKLIST = [
    Path("C:/Windows"),
    Path("C:/Program Files"),
    Path("C:/Program Files (x86)"),
    Path("C:/Users/Default"),
]

JUNK_EXTENSIONS = {
    ".tmp",
    ".temp",
    ".bak",
    ".old",
    ".log",
    ".cache",
    ".dmp",
}

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".scr",
}

MAX_SCAN_FILES = 5000
RAPID_CREATION_WINDOW_SECONDS = 20
RAPID_CREATION_THRESHOLD = 25


@dataclass
class Alert:
    level: str
    category: str
    message: str
    path: str
    timestamp: float
    metadata: Dict[str, object]


def _setup_logging() -> logging.Logger:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("local_defense")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    file_handler = logging.FileHandler(AUDIT_LOG, encoding="utf-8")
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.addHandler(logging.StreamHandler())
    return logger


LOGGER = _setup_logging()


class PermissionManager:
    def __init__(self, permission_file: Path):
        self.permission_file = permission_file
        self.permission_file.parent.mkdir(parents=True, exist_ok=True)
        self.allowed_dirs: List[str] = []
        self._load()

    def _load(self) -> None:
        if not self.permission_file.exists():
            self._save()
            return
        try:
            data = json.loads(self.permission_file.read_text(encoding="utf-8"))
            self.allowed_dirs = data.get("allowed_dirs", [])
        except (json.JSONDecodeError, OSError):
            LOGGER.warning("Permission file unreadable. Reinitializing.")
            self.allowed_dirs = []
            self._save()

    def _save(self) -> None:
        payload = {"allowed_dirs": sorted(set(self.allowed_dirs))}
        self.permission_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @staticmethod
    def _normalize(path: Path) -> Path:
        return path.expanduser().resolve()

    def is_sensitive(self, target: Path) -> bool:
        normalized = self._normalize(target)
        return any(self._is_subpath(normalized, root.resolve()) for root in SENSITIVE_BLOCKLIST)

    def _is_subpath(self, child: Path, parent: Path) -> bool:
        try:
            child.relative_to(parent)
            return True
        except ValueError:
            return False

    def grant(self, target: Path, force: bool = False) -> Tuple[bool, str]:
        normalized = self._normalize(target)
        if not normalized.exists() or not normalized.is_dir():
            return False, f"{normalized} is not a valid directory."
        if self.is_sensitive(normalized) and not force:
            return False, f"{normalized} is sensitive and requires --force."
        path_str = str(normalized)
        if path_str not in self.allowed_dirs:
            self.allowed_dirs.append(path_str)
            self._save()
        LOGGER.info("PERMISSION_GRANTED path=%s", normalized)
        return True, f"Granted access to: {normalized}"

    def is_allowed(self, target: Path) -> bool:
        normalized = self._normalize(target)
        for allowed in self.allowed_dirs:
            if self._is_subpath(normalized, Path(allowed)):
                return True
        return False

    def assert_allowed(self, target: Path) -> None:
        if not self.is_allowed(target):
            raise PermissionError(f"Path is not user-approved: {target}")


class LocalAIAnalyzer:
    """
    Rule-based local analyzer (no external API/network).
    """

    def evaluate(self, path: Path, size: int, event_type: str, hidden: bool) -> Tuple[str, List[str]]:
        reasons: List[str] = []
        suffixes = "".join(path.suffixes).lower()
        name_lower = path.name.lower()

        if hidden:
            reasons.append("hidden file")
        if any(name_lower.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
            reasons.append("executable/script extension")
        if ".pdf.exe" in suffixes or ".txt.exe" in suffixes or ".jpg.exe" in suffixes:
            reasons.append("double extension masquerading")
        if size > 100 * 1024 * 1024:
            reasons.append("unusually large file")
        if event_type == "created" and path.suffix.lower() in SUSPICIOUS_EXTENSIONS:
            reasons.append("new executable/script created")

        if len(reasons) >= 3:
            return "high", reasons
        if reasons:
            return "medium", reasons
        return "low", []


class SecureFileScanner:
    def __init__(self, permission_manager: PermissionManager, analyzer: LocalAIAnalyzer):
        self.permissions = permission_manager
        self.analyzer = analyzer
        self.baseline_hashes: Dict[str, str] = {}

    def _safe_stat(self, path: Path) -> Optional[os.stat_result]:
        try:
            return path.stat()
        except (PermissionError, FileNotFoundError, OSError) as exc:
            LOGGER.warning("STAT_FAILED path=%s error=%s", path, exc)
            return None

    def _hash_file(self, path: Path) -> Optional[str]:
        hasher = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(8192)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return hasher.hexdigest()
        except (PermissionError, OSError) as exc:
            LOGGER.warning("HASH_FAILED path=%s error=%s", path, exc)
            return None

    def _is_hidden(self, path: Path) -> bool:
        if path.name.startswith("."):
            return True
        try:
            attrs = os.stat(path).st_file_attributes  # type: ignore[attr-defined]
            return bool(attrs & stat.FILE_ATTRIBUTE_HIDDEN)  # type: ignore[attr-defined]
        except Exception:
            return False

    def _is_junk(self, path: Path, st: os.stat_result) -> bool:
        age_days = (time.time() - st.st_mtime) / 86400
        return path.suffix.lower() in JUNK_EXTENSIONS or (path.name.startswith("~$") and age_days > 2)

    def scan_directory(self, root: Path) -> Dict[str, object]:
        self.permissions.assert_allowed(root)
        root = root.expanduser().resolve()
        LOGGER.info("SCAN_STARTED root=%s", root)

        scanned = 0
        junk_files: List[str] = []
        suspicious: List[Alert] = []
        changed_files: List[str] = []
        access_denied = 0

        for current_root, dirs, files in os.walk(root):
            if scanned >= MAX_SCAN_FILES:
                LOGGER.warning("SCAN_LIMIT_REACHED max=%s", MAX_SCAN_FILES)
                break

            cur_path = Path(current_root)
            dirs[:] = [d for d in dirs if not d.startswith("$RECYCLE.BIN")]

            for file_name in files:
                if scanned >= MAX_SCAN_FILES:
                    break
                file_path = cur_path / file_name
                scanned += 1

                st = self._safe_stat(file_path)
                if st is None:
                    access_denied += 1
                    continue
                hidden = self._is_hidden(file_path)

                if self._is_junk(file_path, st):
                    junk_files.append(str(file_path))

                digest = self._hash_file(file_path)
                if digest:
                    key = str(file_path)
                    old_digest = self.baseline_hashes.get(key)
                    if old_digest and old_digest != digest:
                        changed_files.append(key)
                    self.baseline_hashes[key] = digest

                level, reasons = self.analyzer.evaluate(file_path, st.st_size, "scan", hidden)
                if level in {"medium", "high"}:
                    suspicious.append(
                        Alert(
                            level=level,
                            category="suspicious_file",
                            message=", ".join(reasons),
                            path=str(file_path),
                            timestamp=time.time(),
                            metadata={"size": st.st_size, "hidden": hidden},
                        )
                    )

        result = {
            "root": str(root),
            "scanned_files": scanned,
            "changed_files": changed_files,
            "junk_files": junk_files,
            "access_denied_count": access_denied,
            "suspicious_alerts": [asdict(a) for a in suspicious],
            "process_snapshot": self._process_snapshot(),
        }
        LOGGER.info(
            "SCAN_FINISHED root=%s scanned=%s junk=%s suspicious=%s access_denied=%s",
            root,
            scanned,
            len(junk_files),
            len(suspicious),
            access_denied,
        )
        return result

    def _process_snapshot(self) -> Dict[str, object]:
        try:
            cpu = psutil.cpu_percent(interval=0.25)
            mem = psutil.virtual_memory().percent
            top = []
            for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
                try:
                    info = proc.info
                    top.append(info)
                except (psutil.Error, PermissionError):
                    continue
            top = sorted(top, key=lambda p: (p.get("cpu_percent") or 0), reverse=True)[:5]
            return {"cpu_percent": cpu, "memory_percent": mem, "top_processes": top}
        except Exception as exc:
            LOGGER.warning("PROCESS_SNAPSHOT_FAILED error=%s", exc)
            return {"error": str(exc)}


class MonitorHandler(FileSystemEventHandler):
    def __init__(self, scanner: SecureFileScanner, alert_queue: Deque[Alert], counters: Dict[str, Deque[float]]):
        super().__init__()
        self.scanner = scanner
        self.alert_queue = alert_queue
        self.counters = counters

    def _record_event(self, event_type: str, path_str: str) -> None:
        path = Path(path_str)
        st = self.scanner._safe_stat(path)
        size = st.st_size if st else 0
        hidden = self.scanner._is_hidden(path)
        now = time.time()

        level, reasons = self.scanner.analyzer.evaluate(path, size, event_type, hidden)
        if level in {"medium", "high"}:
            self.alert_queue.append(
                Alert(
                    level=level,
                    category="filesystem_event",
                    message=f"{event_type}: {', '.join(reasons)}",
                    path=str(path),
                    timestamp=now,
                    metadata={"size": size},
                )
            )

        self.counters["created"].append(now) if event_type == "created" else None
        while self.counters["created"] and now - self.counters["created"][0] > RAPID_CREATION_WINDOW_SECONDS:
            self.counters["created"].popleft()

        if len(self.counters["created"]) >= RAPID_CREATION_THRESHOLD:
            self.alert_queue.append(
                Alert(
                    level="high",
                    category="behavior_anomaly",
                    message="Rapid file creation detected",
                    path=str(path.parent),
                    timestamp=now,
                    metadata={
                        "window_seconds": RAPID_CREATION_WINDOW_SECONDS,
                        "created_files": len(self.counters["created"]),
                    },
                )
            )
            self.counters["created"].clear()

        LOGGER.info("EVENT type=%s path=%s level=%s", event_type, path, level)

    def on_created(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self._record_event("created", event.src_path)

    def on_modified(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self._record_event("modified", event.src_path)

    def on_moved(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self._record_event("moved", event.dest_path)


class LocalDefenseEngine:
    def __init__(self, permission_manager: PermissionManager):
        self.permissions = permission_manager
        self.analyzer = LocalAIAnalyzer()
        self.scanner = SecureFileScanner(permission_manager, self.analyzer)
        self.alert_queue: Deque[Alert] = deque(maxlen=5000)
        self.observers: List[Observer] = []
        self.counters: Dict[str, Deque[float]] = defaultdict(deque)
        self._alert_lock = threading.Lock()

    def run_scan(self, target: Path) -> Dict[str, object]:
        report = self.scanner.scan_directory(target)
        with self._alert_lock:
            for alert in report["suspicious_alerts"]:
                self._write_alert(Alert(**alert))
        return report

    def start_monitoring(self, targets: Iterable[Path], recursive: bool = True) -> None:
        if Observer is None:
            raise RuntimeError("watchdog is not available. Install with: pip install watchdog")

        handler = MonitorHandler(self.scanner, self.alert_queue, self.counters)
        for target in targets:
            self.permissions.assert_allowed(target)
            target = target.expanduser().resolve()
            observer = Observer()
            observer.schedule(handler, str(target), recursive=recursive)
            observer.start()
            self.observers.append(observer)
            LOGGER.info("MONITOR_STARTED path=%s", target)

        monitor_thread = threading.Thread(target=self._flush_alerts_loop, daemon=True)
        monitor_thread.start()

    def stop_monitoring(self) -> None:
        for observer in self.observers:
            observer.stop()
        for observer in self.observers:
            observer.join(timeout=2)
        self.observers.clear()
        LOGGER.info("MONITOR_STOPPED")

    def _flush_alerts_loop(self) -> None:
        while True:
            try:
                if self.alert_queue:
                    with self._alert_lock:
                        alert = self.alert_queue.popleft()
                        self._write_alert(alert)
                else:
                    time.sleep(0.5)
            except Exception as exc:
                LOGGER.warning("ALERT_FLUSH_ERROR error=%s", exc)
                time.sleep(1)

    def _write_alert(self, alert: Alert) -> None:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        with ALERTS_FILE.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")
        LOGGER.warning("ALERT level=%s category=%s path=%s", alert.level, alert.category, alert.path)


def _default_allowed_dirs() -> List[Path]:
    home = Path.home()
    return [home / "Documents", home / "Downloads"]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local AI-based adaptive cyber defense file monitor.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    grant = sub.add_parser("grant", help="Grant directory permission.")
    grant.add_argument("path", help="Directory path to allow.")
    grant.add_argument("--force", action="store_true", help="Allow sensitive directory explicitly.")

    sub.add_parser("list-permissions", help="List approved directories.")

    scan = sub.add_parser("scan", help="Run safe local scan on an approved directory.")
    scan.add_argument("path", help="Approved path to scan.")

    monitor = sub.add_parser("monitor", help="Start real-time monitoring for approved directories.")
    monitor.add_argument("--path", action="append", help="Approved path to monitor. Can repeat.")
    monitor.add_argument("--minutes", type=int, default=5, help="Monitoring duration in minutes.")

    sub.add_parser("bootstrap-safe-defaults", help="Grant Documents and Downloads if they exist.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manager = PermissionManager(PERMISSION_FILE)
    engine = LocalDefenseEngine(manager)

    try:
        if args.cmd == "bootstrap-safe-defaults":
            for path in _default_allowed_dirs():
                if path.exists():
                    ok, msg = manager.grant(path)
                    print(msg if ok else f"SKIPPED: {msg}")
            return

        if args.cmd == "grant":
            ok, message = manager.grant(Path(args.path), force=args.force)
            print(message)
            raise SystemExit(0 if ok else 1)

        if args.cmd == "list-permissions":
            print(json.dumps({"allowed_dirs": manager.allowed_dirs}, indent=2))
            return

        if args.cmd == "scan":
            report = engine.run_scan(Path(args.path))
            print(json.dumps(report, indent=2))
            return

        if args.cmd == "monitor":
            paths = [Path(p) for p in args.path] if args.path else [Path(p) for p in manager.allowed_dirs]
            if not paths:
                raise SystemExit("No monitoring targets. Grant paths first or provide --path.")
            engine.start_monitoring(paths)
            end_time = time.time() + (args.minutes * 60)
            print(f"Monitoring started for {len(paths)} path(s) for {args.minutes} minute(s). Ctrl+C to stop.")
            while time.time() < end_time:
                time.sleep(1)
            engine.stop_monitoring()
            return
    except PermissionError as exc:
        LOGGER.error("PERMISSION_ERROR %s", exc)
        print(f"Permission error: {exc}")
        raise SystemExit(1)
    except KeyboardInterrupt:
        engine.stop_monitoring()
        print("Monitoring stopped by user.")
    except Exception as exc:
        LOGGER.exception("FATAL_ERROR %s", exc)
        print(f"Fatal error: {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
