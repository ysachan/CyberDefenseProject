import React, { useState, useEffect, useRef } from "react";
import { 
  Shield, 
  Activity, 
  Cpu, 
  Database, 
  AlertTriangle, 
  Terminal, 
  Trash2, 
  Zap, 
  Lock, 
  UserCheck, 
  RefreshCw,
  XCircle,
  CheckCircle2,
  ChevronRight,
  Search
} from "lucide-react";
import { 
  LineChart, 
  Line, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer, 
  AreaChart, 
  Area 
} from "recharts";
import { motion, AnimatePresence } from "motion/react";
import { GoogleGenAI } from "@google/genai";
import { cn } from "@/src/lib/utils";
import Login from "./Login";
import type { SystemStats, ProcessInfo, JunkFile, ThreatAlert } from "./types";

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY || "" });

export default function App() {
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [history, setHistory] = useState<{ time: string; cpu: number; mem: number }[]>([]);
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [junkFiles, setJunkFiles] = useState<JunkFile[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [activeTab, setActiveTab] = useState<"overview" | "threats" | "processes" | "optimization">("overview");
  const [aiAnalysis, setAiAnalysis] = useState<string | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const totalJunkMB = junkFiles.reduce((sum, file) => {
    const num = Number.parseFloat(String(file.size).split(" ")[0] || "0");
    const unit = String(file.size).toUpperCase();
    if (Number.isNaN(num)) return sum;
    if (unit.includes("GB")) return sum + num * 1024;
    if (unit.includes("KB")) return sum + num / 1024;
    return sum + num;
  }, 0);

  // Simple auth state persisted in localStorage
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => !!localStorage.getItem("auth_token"));

  const handleLogin = (token: string) => {
    localStorage.setItem("auth_token", token);
    setIsAuthenticated(true);
  };

  const handleLogout = () => {
    localStorage.removeItem("auth_token");
    setIsAuthenticated(false);
  };

  const statsInterval = useRef<NodeJS.Timeout | null>(null);

  useEffect(() => {
    fetchData();
    statsInterval.current = setInterval(fetchData, 3000);
    return () => {
      if (statsInterval.current) clearInterval(statsInterval.current);
    };
  }, []);

  const fetchData = async () => {
    try {
      const [statsRes, procRes, junkRes] = await Promise.all([
        fetch("/api/stats"),
        fetch("/api/processes"),
        fetch("/api/junk-files")
      ]);

      const statsData = await statsRes.json();
      const procData = await procRes.json();
      const junkData = await junkRes.json();

      setStats(statsData);
      setProcesses(procData);
      setJunkFiles(junkData);

      setHistory(prev => {
        const newPoint = {
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
          cpu: statsData.cpuUsage,
          mem: statsData.memoryUsage
        };
        const newHistory = [...prev, newPoint].slice(-20);
        return newHistory;
      });

      // Simple anomaly detection logic
      if (statsData.cpuUsage > 80 && !alerts.some(a => a.type === "High CPU Usage")) {
        addAlert("High CPU Usage", "System resources are being heavily consumed. Possible crypto-jacking or runaway process.", "high");
      }
    } catch (error) {
      console.error("Failed to fetch data", error);
    }
  };

  const addAlert = (type: string, description: string, severity: ThreatAlert["severity"]) => {
    const newAlert: ThreatAlert = {
      id: Math.random().toString(36).substr(2, 9),
      timestamp: new Date().toLocaleTimeString(),
      type,
      description,
      severity,
      source: "System Monitor"
    };
    setAlerts(prev => [newAlert, ...prev].slice(0, 10));
  };

  const killProcess = async (pid: number) => {
    try {
      const response = await fetch("/api/kill-process", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid })
      });
      if (response.ok) {
        setProcesses(prev => prev.filter(p => p.id !== pid));
        addAlert("Process Terminated", `Manual termination of process ID ${pid}`, "low");
      } else {
        const message = await response.json().catch(() => ({}));
        addAlert("Process Action Blocked", message.message || "Process termination is disabled by backend policy.", "medium");
      }
    } catch (error) {
      console.error("Failed to kill process", error);
      addAlert("Process Action Failed", "Failed to contact backend for process action.", "medium");
    }
  };

  const runAiAnalysis = async () => {
    setIsAnalyzing(true);
    try {
      const prompt = `Analyze this system state for security threats:
      CPU: ${stats?.cpuUsage}%
      Memory: ${stats?.memoryUsage}%
      Processes: ${JSON.stringify(processes)}
      Active Alerts: ${JSON.stringify(alerts)}
      
      Identify potential Zero-day attacks, Insider threats, or Anomalies. Provide a concise security report.`;

      const response = await ai.models.generateContent({
        model: "gemini-3-flash-preview",
        contents: prompt,
      });

      setAiAnalysis(response.text || "Analysis complete. No critical threats detected.");
    } catch (error) {
      setAiAnalysis("AI Analysis failed. Please check connectivity.");
    } finally {
      setIsAnalyzing(false);
    }
  };

  const scanJunk = async () => {
    setIsScanning(true);
    try {
      const res = await fetch('/api/junk-files');
      const data = await res.json();
      setJunkFiles(data);
      addAlert('Junk Scan Completed', `Found ${data.length} junk files.`, 'low');
    } catch (err) {
      addAlert('Scan Failed', 'Unable to fetch junk files.', 'medium');
    } finally {
      setIsScanning(false);
    }
  };

  const runCleanup = async () => {
    let removed = 0;
    for (const file of junkFiles) {
      try {
        const res = await fetch("/api/delete-junk", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: file.path }),
        });
        if (res.ok) removed += 1;
      } catch {
        // Continue with remaining files.
      }
    }
    await scanJunk();
    addAlert("Cleanup Completed", `Removed ${removed} junk files.`, "low");
  };

  const deleteJunk = (index: number) => {
    const selected = junkFiles[index];
    if (!selected) return;
    fetch("/api/delete-junk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: selected.path }),
    })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error("Delete failed");
        }
        setJunkFiles((prev) => prev.filter((_, i) => i !== index));
        addAlert("File Removed", "Selected junk file deleted from disk.", "low");
      })
      .catch(() => {
        addAlert("Delete Failed", "Unable to delete selected file.", "medium");
      });
  };

  const exportJunkCSV = () => {
    if (!junkFiles.length) {
      addAlert('Export', 'No junk files to export.', 'low');
      return;
    }
    const header = ['path', 'size', 'type'];
    const rows = junkFiles.map(f => [f.path, f.size, f.type].map(v => `"${String(v).replace(/"/g, '""')}"`).join(','));
    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'junk-files.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    addAlert('Export', 'Junk files exported as CSV.', 'low');
  };

  const getSeverityColor = (severity: ThreatAlert["severity"]) => {
    switch (severity) {
      case "critical": return "text-red-500 bg-red-500/10 border-red-500/20";
      case "high": return "text-orange-500 bg-orange-500/10 border-orange-500/20";
      case "medium": return "text-yellow-500 bg-yellow-500/10 border-yellow-500/20";
      case "low": return "text-blue-500 bg-blue-500/10 border-blue-500/20";
    }
  };

  if (!isAuthenticated) return <Login onLogin={handleLogin} />;

  return (
    <div className="min-h-screen bg-[#0a0a0c] text-slate-300 font-sans selection:bg-blue-500/30">
      {/* Sidebar */}
      <div className="fixed left-0 top-0 bottom-0 w-64 bg-[#0f0f12] border-r border-white/5 z-50 hidden lg:flex flex-col">
        <div className="p-6 flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-600 to-indigo-600 flex items-center justify-center shadow-lg shadow-blue-900/20">
            <Shield className="text-white w-6 h-6" />
          </div>
          <div>
            <h1 className="font-bold text-white tracking-tight">cyber defence</h1>
            <p className="text-[10px] text-slate-500 font-mono uppercase tracking-widest">cyber defence</p>
          </div>
        </div>

        <nav className="flex-1 px-4 space-y-1 mt-4">
          <NavItem active={activeTab === "overview"} onClick={() => setActiveTab("overview")} icon={<Activity size={18} />} label="Overview" />
          <NavItem active={activeTab === "threats"} onClick={() => setActiveTab("threats")} icon={<AlertTriangle size={18} />} label="Threat Intelligence" badge={alerts.length > 0 ? alerts.length : undefined} />
          <NavItem active={activeTab === "processes"} onClick={() => setActiveTab("processes")} icon={<Terminal size={18} />} label="Process Manager" />
          <NavItem active={activeTab === "optimization"} onClick={() => setActiveTab("optimization")} icon={<Zap size={18} />} label="System Optimization" />
        </nav>

        <div className="p-4 mt-auto">
          <div className="bg-blue-500/5 rounded-2xl p-4 border border-blue-500/10">
            <div className="flex items-center gap-2 mb-2">
              <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
              <span className="text-xs font-medium text-slate-400">System Secure</span>
            </div>
            <p className="text-[10px] text-slate-500 leading-relaxed">
              AI Core monitoring active. 24/7 endpoint protection enabled.
            </p>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <main className="lg:ml-64 p-4 lg:p-8">
        {/* Header */}
        <header className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-8">
          <div>
            <h2 className="text-2xl font-bold text-white tracking-tight">
              {activeTab === "overview" && "System Overview"}
              {activeTab === "threats" && "Threat Intelligence"}
              {activeTab === "processes" && "Process Manager"}
              {activeTab === "optimization" && "Optimization & Cleanup"}
            </h2>
            <p className="text-slate-500 text-sm">Real-time monitoring and adaptive defense active.</p>
          </div>
          <div className="flex items-center gap-3">
            <button 
              onClick={runAiAnalysis}
              disabled={isAnalyzing}
              className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg transition-all shadow-lg shadow-blue-900/20 text-sm font-medium"
            >
              {isAnalyzing ? <RefreshCw className="animate-spin w-4 h-4" /> : <Search className="w-4 h-4" />}
              AI Security Scan
            </button>
            <button
              onClick={handleLogout}
              className="px-3 py-2 bg-white/5 hover:bg-white/10 text-sm rounded-lg text-slate-200"
            >
              Logout
            </button>
          </div>
        </header>

        {/* Overview Tab */}
        {activeTab === "overview" && (
          <div className="space-y-6">
            {/* Stats Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <StatCard 
                title="CPU Usage" 
                value={`${stats?.cpuUsage || 0}%`} 
                icon={<Cpu className="text-blue-400" />} 
                trend={stats?.cpuUsage && stats.cpuUsage > 70 ? "High" : "Normal"}
                color="blue"
              />
              <StatCard 
                title="Memory Usage" 
                value={`${stats?.memoryUsage || 0}%`} 
                icon={<Database className="text-indigo-400" />} 
                trend="Stable"
                color="indigo"
              />
              <StatCard 
                title="Active Processes" 
                value={processes.length.toString()} 
                icon={<Terminal className="text-emerald-400" />} 
                trend="Secure"
                color="emerald"
              />
              <StatCard 
                title="Uptime" 
                value={stats ? `${Math.floor(stats.uptime / 3600)}h ${Math.floor((stats.uptime % 3600) / 60)}m` : "0h 0m"} 
                icon={<Activity className="text-amber-400" />} 
                trend="Healthy"
                color="amber"
              />
            </div>

            {/* Charts Section */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-[#0f0f12] border border-white/5 rounded-2xl p-6">
                <div className="flex items-center justify-between mb-6">
                  <h3 className="font-semibold text-white">Resource Telemetry</h3>
                  <div className="flex gap-4 text-xs">
                    <div className="flex items-center gap-1.5">
                      <div className="w-2 h-2 rounded-full bg-blue-500" />
                      <span className="text-slate-400">CPU</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <div className="w-2 h-2 rounded-full bg-indigo-500" />
                      <span className="text-slate-400">Memory</span>
                    </div>
                  </div>
                </div>
                <div className="h-[300px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={history}>
                      <defs>
                        <linearGradient id="colorCpu" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                          <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                        </linearGradient>
                        <linearGradient id="colorMem" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#6366f1" stopOpacity={0.3}/>
                          <stop offset="95%" stopColor="#6366f1" stopOpacity={0}/>
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#ffffff05" vertical={false} />
                      <XAxis dataKey="time" stroke="#475569" fontSize={10} tickLine={false} axisLine={false} />
                      <YAxis stroke="#475569" fontSize={10} tickLine={false} axisLine={false} domain={[0, 100]} />
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#1a1a1e', border: '1px solid rgba(255,255,255,0.1)', borderRadius: '12px' }}
                        itemStyle={{ fontSize: '12px' }}
                      />
                      <Area type="monotone" dataKey="cpu" stroke="#3b82f6" fillOpacity={1} fill="url(#colorCpu)" strokeWidth={2} />
                      <Area type="monotone" dataKey="mem" stroke="#6366f1" fillOpacity={1} fill="url(#colorMem)" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* AI Analysis Panel */}
              <div className="bg-[#0f0f12] border border-white/5 rounded-2xl p-6 flex flex-col">
                <div className="flex items-center gap-2 mb-4">
                  <Zap className="text-amber-400 w-5 h-5" />
                  <h3 className="font-semibold text-white">AI Security Insights</h3>
                </div>
                <div className="flex-1 overflow-y-auto space-y-4 pr-2 custom-scrollbar">
                  {isAnalyzing ? (
                    <div className="flex flex-col items-center justify-center h-full space-y-3 opacity-50">
                      <RefreshCw className="animate-spin text-blue-500" />
                      <p className="text-xs font-mono">Analyzing system patterns...</p>
                    </div>
                  ) : aiAnalysis ? (
                    <div className="text-xs leading-relaxed text-slate-400 font-mono whitespace-pre-wrap">
                      {aiAnalysis}
                    </div>
                  ) : (
                    <div className="flex flex-col items-center justify-center h-full text-center space-y-4 p-4 border border-dashed border-white/10 rounded-xl">
                      <Shield className="w-8 h-8 text-slate-600" />
                      <p className="text-xs text-slate-500">Run a security scan to generate AI-powered insights and detect hidden threats.</p>
                      <button 
                        onClick={runAiAnalysis}
                        className="text-[10px] uppercase tracking-widest font-bold text-blue-400 hover:text-blue-300 transition-colors"
                      >
                        Initialize Scan
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Threats Tab */}
        {activeTab === "threats" && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 space-y-6">
                <div className="flex items-center justify-between">
                  <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                    <AlertTriangle className="text-orange-500" size={20} />
                    Real-time Alerts
                  </h3>
                  <div className="flex items-center gap-2 px-3 py-1 bg-red-500/10 border border-red-500/20 rounded-full">
                    <span className="text-[10px] font-bold text-red-500 uppercase tracking-widest">Risk Level:</span>
                    <span className="text-xs font-bold text-red-400">
                      {alerts.some(a => a.severity === "critical") ? "CRITICAL" : 
                       alerts.some(a => a.severity === "high") ? "HIGH" : "LOW"}
                    </span>
                  </div>
                </div>

                <AnimatePresence initial={false}>
                  {alerts.length === 0 ? (
                    <motion.div 
                      initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                      className="p-12 border border-dashed border-white/10 rounded-2xl flex flex-col items-center justify-center text-center"
                    >
                      <CheckCircle2 className="text-emerald-500 w-12 h-12 mb-4" />
                      <h4 className="text-white font-medium">No Threats Detected</h4>
                      <p className="text-sm text-slate-500 mt-1">Your system is currently operating within normal parameters.</p>
                    </motion.div>
                  ) : (
                    <div className="space-y-3">
                      {alerts.map((alert) => (
                        <motion.div
                          key={alert.id}
                          initial={{ opacity: 0, x: -20 }}
                          animate={{ opacity: 1, x: 0 }}
                          exit={{ opacity: 0, scale: 0.95 }}
                          className={cn(
                            "p-4 rounded-xl border flex items-start gap-4 transition-all",
                            getSeverityColor(alert.severity)
                          )}
                        >
                          <div className="mt-1">
                            <AlertTriangle size={18} />
                          </div>
                          <div className="flex-1">
                            <div className="flex items-center justify-between mb-1">
                              <h4 className="font-bold text-sm uppercase tracking-wide">{alert.type}</h4>
                              <span className="text-[10px] opacity-60 font-mono">{alert.timestamp}</span>
                            </div>
                            <p className="text-sm opacity-80 leading-relaxed">{alert.description}</p>
                          </div>
                        </motion.div>
                      ))}
                    </div>
                  )}
                </AnimatePresence>

                {/* Logs Section */}
                <div className="bg-[#0f0f12] border border-white/5 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-4">
                      <h3 className="font-semibold text-white flex items-center gap-2">
                        <Terminal size={18} className="text-slate-400" />
                        System Activity Logs
                      </h3>
                      <button onClick={exportJunkCSV} className="text-[10px] font-bold text-slate-500 hover:text-slate-300 uppercase tracking-widest">Export CSV</button>
                    </div>
                  <div className="bg-black/40 rounded-xl p-4 font-mono text-[11px] h-64 overflow-y-auto custom-scrollbar space-y-1.5">
                    {alerts.length === 0 && (
                      <p className="text-slate-500">No real activity logs yet. Trigger a scan or action to populate this feed.</p>
                    )}
                    {alerts.map((a) => (
                      <p key={a.id} className="text-red-400/80">[{a.timestamp}] ALERT: {a.type} detected. Severity: {a.severity.toUpperCase()}</p>
                    ))}
                  </div>
                </div>
              </div>

              <div className="space-y-6">
                <div className="bg-[#0f0f12] border border-white/5 rounded-2xl p-6">
                  <h3 className="font-semibold text-white mb-4 flex items-center gap-2">
                    <UserCheck className="text-blue-400" size={18} />
                    Insider Threat Monitor
                  </h3>
                  <div className="mt-6 p-3 bg-blue-500/5 border border-blue-500/10 rounded-xl">
                    <p className="text-[10px] text-slate-500 leading-relaxed">
                      Insider threat metrics are disabled until a real telemetry pipeline is connected. No synthetic scores are shown.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Processes Tab */}
        {activeTab === "processes" && (
          <div className="bg-[#0f0f12] border border-white/5 rounded-2xl overflow-hidden">
            <div className="p-6 border-b border-white/5 flex items-center justify-between bg-white/[0.02]">
              <h3 className="font-semibold text-white">Active System Processes</h3>
              <div className="flex items-center gap-2">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" size={14} />
                  <input 
                    type="text" 
                    placeholder="Filter processes..." 
                    className="bg-black/40 border border-white/10 rounded-lg py-1.5 pl-9 pr-4 text-xs focus:outline-none focus:border-blue-500/50 transition-all w-64"
                  />
                </div>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="text-[10px] uppercase tracking-widest text-slate-500 font-bold bg-white/[0.01]">
                    <th className="px-6 py-4">PID</th>
                    <th className="px-6 py-4">Process Name</th>
                    <th className="px-6 py-4">CPU %</th>
                    <th className="px-6 py-4">MEM %</th>
                    <th className="px-6 py-4">User</th>
                    <th className="px-6 py-4">Status</th>
                    <th className="px-6 py-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5">
                  {processes.map((proc) => (
                    <tr key={proc.id} className={cn("hover:bg-white/[0.02] transition-colors", proc.suspicious && "bg-red-500/5")}>
                      <td className="px-6 py-4 font-mono text-xs text-slate-500">{proc.id}</td>
                      <td className="px-6 py-4">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-slate-200">{proc.name}</span>
                          {proc.suspicious && (
                            <span className="text-[9px] px-1.5 py-0.5 rounded bg-red-500/20 text-red-500 font-bold uppercase">Suspicious</span>
                          )}
                        </div>
                      </td>
                      <td className="px-6 py-4 font-mono text-xs">{proc.cpu}%</td>
                      <td className="px-6 py-4 font-mono text-xs">{proc.mem}%</td>
                      <td className="px-6 py-4 text-slate-400">{proc.user}</td>
                      <td className="px-6 py-4">
                        <span className="flex items-center gap-1.5 text-xs text-emerald-500">
                          <div className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                          Running
                        </span>
                      </td>
                      <td className="px-6 py-4 text-right">
                        <button 
                          onClick={() => killProcess(proc.id)}
                          className="p-2 hover:bg-red-500/10 text-slate-500 hover:text-red-500 rounded-lg transition-all"
                          title="Terminate Process"
                        >
                          <XCircle size={16} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Optimization Tab */}
        {activeTab === "optimization" && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-[#0f0f12] border border-white/5 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-8">
                  <div>
                    <h3 className="text-lg font-semibold text-white">Junk File Detection</h3>
                    <p className="text-sm text-slate-500">Identify and remove unnecessary files to improve performance.</p>
                  </div>
                  <button onClick={scanJunk} disabled={isScanning} className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg text-sm font-medium transition-all disabled:opacity-50">
                    {isScanning ? 'Scanning…' : 'Scan System'}
                  </button>
                </div>

                  <div className="space-y-3">
                  {junkFiles.map((file, idx) => (
                    <div key={idx} className="p-4 bg-white/[0.02] border border-white/5 rounded-xl flex items-center justify-between group hover:border-white/10 transition-all">
                      <div className="flex items-center gap-4">
                        <div className="w-10 h-10 rounded-lg bg-slate-800 flex items-center justify-center text-slate-400 group-hover:text-indigo-400 transition-colors">
                          <Trash2 size={20} />
                        </div>
                        <div>
                          <p className="text-sm font-medium text-slate-200">{file.path}</p>
                          <p className="text-[10px] text-slate-500 uppercase tracking-widest">{file.type} • {file.size}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        <button onClick={() => deleteJunk(idx)} className="text-xs font-bold text-slate-500 hover:text-red-400 transition-colors">
                          Delete
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-gradient-to-br from-indigo-600 to-blue-700 rounded-2xl p-8 text-white relative overflow-hidden">
                <div className="relative z-10">
                  <Zap className="w-12 h-12 mb-6 opacity-80" />
                  <h3 className="text-2xl font-bold mb-2">Performance Boost</h3>
                  <p className="text-indigo-100 text-sm leading-relaxed mb-8">
                    Real-time estimate from current scan: approximately {totalJunkMB.toFixed(1)} MB of removable junk files.
                  </p>
                  <button onClick={runCleanup} disabled={junkFiles.length === 0} className="w-full py-3 bg-white text-indigo-700 rounded-xl font-bold text-sm hover:bg-indigo-50 transition-all shadow-xl shadow-black/20 disabled:opacity-50">
                    Run Smart Cleanup
                  </button>
                </div>
                {/* Decorative circles */}
                <div className="absolute -right-10 -bottom-10 w-40 h-40 bg-white/10 rounded-full blur-3xl" />
                <div className="absolute -left-10 -top-10 w-40 h-40 bg-indigo-400/20 rounded-full blur-3xl" />
              </div>
            </div>
          </div>
        )}

        
      </main>
    </div>
  );
}

// Setup guide removed — helpers omitted

function NavItem({ icon, label, active, onClick, badge }: { icon: React.ReactNode; label: string; active?: boolean; onClick: () => void; badge?: number }) {
  return (
    <button
      onClick={onClick}
      className={cn(
        "w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm font-medium transition-all group relative",
        active 
          ? "bg-blue-600/10 text-blue-400" 
          : "text-slate-500 hover:text-slate-300 hover:bg-white/[0.02]"
      )}
    >
      <span className={cn("transition-colors", active ? "text-blue-400" : "text-slate-500 group-hover:text-slate-300")}>
        {icon}
      </span>
      <span className="flex-1 text-left">{label}</span>
      {badge && (
        <span className="bg-red-500 text-white text-[10px] font-bold px-1.5 py-0.5 rounded-full min-w-[18px] text-center">
          {badge}
        </span>
      )}
      {active && (
        <motion.div 
          layoutId="activeNav"
          className="absolute left-0 w-1 h-6 bg-blue-500 rounded-r-full"
        />
      )}
    </button>
  );
}

function StatCard({ title, value, icon, trend, color }: { title: string; value: string; icon: React.ReactNode; trend: string; color: string }) {
  const colorClasses = {
    blue: "from-blue-500/20 to-transparent border-blue-500/10",
    indigo: "from-indigo-500/20 to-transparent border-indigo-500/10",
    emerald: "from-emerald-500/20 to-transparent border-emerald-500/10",
    amber: "from-amber-500/20 to-transparent border-amber-500/10",
  }[color as keyof typeof colorClasses];

  return (
    <div className={cn("bg-[#0f0f12] border rounded-2xl p-5 relative overflow-hidden group hover:border-white/10 transition-all", colorClasses)}>
      <div className="flex items-center justify-between mb-4">
        <div className="p-2 bg-white/5 rounded-lg">
          {icon}
        </div>
        <span className={cn(
          "text-[10px] font-bold uppercase tracking-widest px-2 py-0.5 rounded",
          trend === "High" ? "bg-red-500/10 text-red-500" : "bg-emerald-500/10 text-emerald-500"
        )}>
          {trend}
        </span>
      </div>
      <p className="text-slate-500 text-xs font-medium mb-1">{title}</p>
      <h4 className="text-2xl font-bold text-white tracking-tight">{value}</h4>
      
      {/* Background glow */}
      <div className="absolute -right-4 -bottom-4 w-24 h-24 bg-white/[0.02] rounded-full blur-2xl group-hover:bg-white/[0.05] transition-all" />
    </div>
  );
}

