import React, { useState } from "react";

type Props = {
  onLogin: (token: string) => void;
};

export default function Login({ onLogin }: Props) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    // Simple mock auth: admin / password
    if ((username === "admin" && password === "password") || username === "guest") {
      const token = btoa(`${username}:${Date.now()}`);
      onLogin(token);
      return;
    }
    setError("Invalid credentials. Try 'admin' / 'password' or use Guest.");
  };

  const guest = () => {
    const token = btoa(`guest:${Date.now()}`);
    onLogin(token);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#0a0a0c]">
      <form onSubmit={submit} className="w-full max-w-md bg-[#0f0f12] p-8 rounded-2xl border border-white/5">
        <h2 className="text-2xl font-bold text-white mb-2">Sign in</h2>
        <p className="text-sm text-slate-500 mb-6">Enter credentials to access the Cyber Defence dashboard.</p>

        {error && <div className="text-sm text-red-400 mb-4">{error}</div>}

        <label className="block text-sm text-slate-400 mb-1">Username</label>
        <input value={username} onChange={e => setUsername(e.target.value)} className="w-full mb-4 px-3 py-2 bg-white/5 rounded-md text-slate-200" />

        <label className="block text-sm text-slate-400 mb-1">Password</label>
        <input type="password" value={password} onChange={e => setPassword(e.target.value)} className="w-full mb-6 px-3 py-2 bg-white/5 rounded-md text-slate-200" />

        <div className="flex gap-3">
          <button type="submit" className="flex-1 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-md">Sign in</button>
          <button type="button" onClick={guest} className="px-4 py-2 bg-white/5 hover:bg-white/10 text-slate-200 rounded-md">Guest</button>
        </div>
      </form>
    </div>
  );
}
