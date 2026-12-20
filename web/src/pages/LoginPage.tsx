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
    <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] px-4 py-8">
      <div className="w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white p-8">
        <div className="mb-6">
          <div className="flex items-center gap-2">
            <span className="font-display inline-flex items-center gap-1.5 rounded bg-[#1E3A8A] px-2.5 py-0.5 text-xs font-bold tracking-tight text-white">
              <svg
                className="h-3.5 w-3.5 text-blue-200"
                viewBox="0 0 16 16"
                fill="none"
                aria-hidden="true"
              >
                <path
                  d="M2.25 3.25L8 13L13.75 3.25"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="square"
                />
                <path
                  d="M5.25 3.25L8 7.9L10.75 3.25"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="square"
                  opacity="0.6"
                />
              </svg>
              VLOCT
            </span>
            <span className="rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2 py-0.5 text-[11px] font-medium text-[#334155]">
              Malaysia v1.0 Assurance
            </span>
          </div>
          <h1 className="mt-4 font-display text-2xl font-bold text-[#0F172A]">
            Sovereign Cyber &amp; AI Governance
          </h1>
          <p className="mt-1 text-[13px] text-[#475569]">
            Sign in with your tenant administrator or external auditor credentials.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              className="block text-xs font-semibold text-[#0F172A] mb-1.5"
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
              className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none"
            />
          </div>

          <div>
            <label
              className="block text-xs font-semibold text-[#0F172A] mb-1.5"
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
              className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-xs text-[#991B1B]">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-[#1E3A8A] py-2.5 text-[13px] font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-50 transition"
          >
            {loading ? "Authenticating..." : "Sign In"}
          </button>
        </form>

        <div className="mt-6 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-xs text-[#475569]">
          <div className="font-semibold text-[#0F172A] mb-1.5">Local Demo Credentials</div>
          <div className="space-y-1">
            <div>
              Admin:{" "}
              <code className="font-mono text-[11px] text-[#0F172A]">admin@alpha.local</code> /{" "}
              <code className="font-mono text-[11px] text-[#0F172A]">AlphaAdminPassword123!</code>
            </div>
            <div>
              Auditor:{" "}
              <code className="font-mono text-[11px] text-[#0F172A]">auditor@alpha.local</code> /{" "}
              <code className="font-mono text-[11px] text-[#0F172A]">AlphaAuditorPassword123!</code>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
