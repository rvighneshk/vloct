import React, { useState } from "react";
import { AuthUser, login } from "../api/client";

interface LoginPageProps {
  onAuthenticated: (user: AuthUser) => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onAuthenticated }) => {
  const [email, setEmail] = useState("admin@alpha.local");
  const [password, setPassword] = useState("AlphaAdminPassword123!");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const user = await login(email.trim(), password);
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#070B14] px-4 py-8 text-[#E2E8F0]">
      <div className="w-full max-w-md rounded-xl border border-white/[0.08] bg-[#0B0F19] p-8 shadow-2xl">
        <div className="mb-6">
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-display text-2xl font-extrabold tracking-tight text-[#F8FAFC]">
              VLOCT
            </span>
            <span className="rounded border border-white/10 bg-slate-500/15 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
              Malaysia v1.0
            </span>
          </div>
          <div className="mt-1 text-xs font-semibold uppercase tracking-wider text-slate-400">
            SOVEREIGN CYBER &amp; AI GOVERNANCE
          </div>
          <p className="mt-4 text-sm leading-relaxed text-slate-300">
            Sign in with your tenant administrator or external auditor credentials.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              className="block text-xs font-semibold text-[#E2E8F0] mb-1.5"
              htmlFor="email"
            >
              Email Address
            </label>
            <input
              id="email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-2 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              className="block text-xs font-semibold text-[#E2E8F0] mb-1.5"
              htmlFor="password"
            >
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-2 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-md border border-red-500/25 bg-red-500/15 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-blue-600 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-50 transition"
          >
            {loading ? "Authenticating..." : "Sign In"}
          </button>
        </form>

        <div className="mt-6 rounded-lg border border-white/[0.08] bg-[#111827]/75 p-4 text-xs text-slate-300">
          <div className="font-semibold text-[#F8FAFC] mb-1.5">Local Demo Credentials</div>
          <div className="space-y-1.5">
            <div>
              Admin:{" "}
              <code className="font-mono text-xs text-[#E2E8F0]">admin@alpha.local</code> /{" "}
              <code className="font-mono text-xs text-[#E2E8F0]">AlphaAdminPassword123!</code>
            </div>
            <div>
              Auditor:{" "}
              <code className="font-mono text-xs text-[#E2E8F0]">auditor@alpha.local</code> /{" "}
              <code className="font-mono text-xs text-[#E2E8F0]">AlphaAuditorPassword123!</code>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
