import { Link, useSearchParams } from "react-router";
import { Ban } from "lucide-react";
import { PublicShell } from "./PublicShell";

export function Blocked() {
  const [params] = useSearchParams();
  const app = params.get("app") ?? "this application";
  const notAssigned = params.get("reason") === "not_assigned";
  return (
    <PublicShell>
      <div className="sheet px-6 py-7 shadow-[0_8px_24px_rgb(16_24_40/0.06)] sm:px-8">
        <Ban className="size-7 text-bad" aria-hidden />
        <h1 className="mt-3 text-xl font-bold">{notAssigned ? `You don't have access to ${app}` : `Sign-in to ${app} was blocked`}</h1>
        <p className="mt-2 leading-relaxed text-ink-soft">
          {notAssigned
            ? "Your account isn't assigned to this application. You can ask for access, and your manager will be asked to approve it."
            : "Your organisation's access policy doesn't allow this sign-in right now, for example because of where you're signing in from. Contact your IT team if you need access."}
        </p>
        <div className="mt-5 flex gap-2">
          {notAssigned && <Link to="/requests" className="btn btn-primary">Request access</Link>}
          <Link to="/" className="btn btn-quiet">Go to My Access</Link>
        </div>
      </div>
    </PublicShell>
  );
}
