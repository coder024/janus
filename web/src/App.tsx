import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router";
import type { ReactNode } from "react";
import { SessionProvider, useSession } from "./lib/session";
import { AppShell } from "./components/AppShell";
import { Loading } from "./components/ui";
import { SignIn } from "./pages/public/SignIn";
import { Activate } from "./pages/public/Activate";
import { Blocked } from "./pages/public/Blocked";
import { Playground, PlaygroundCallback } from "./pages/public/Playground";
import { Home } from "./pages/me/Home";
import { RequestAccess } from "./pages/me/RequestAccess";
import { Approvals } from "./pages/me/Approvals";
import { Reviews } from "./pages/me/Reviews";
import { Team } from "./pages/me/Team";
import { Security } from "./pages/me/Security";
import { Overview } from "./pages/admin/Overview";
import { Identities } from "./pages/admin/Identities";
import { IdentityDetail } from "./pages/admin/IdentityDetail";
import { Applications } from "./pages/admin/Applications";
import { ApplicationDetail } from "./pages/admin/ApplicationDetail";
import { Lifecycle } from "./pages/admin/Lifecycle";
import { Policies } from "./pages/admin/Policies";
import { Governance } from "./pages/admin/Governance";
import { CampaignDetail } from "./pages/admin/CampaignDetail";
import { Logs } from "./pages/admin/Logs";
import { Settings } from "./pages/admin/Settings";
import { Workloads } from "./pages/admin/Workloads";
import { WorkloadDetail } from "./pages/admin/WorkloadDetail";
import { Compliance } from "./pages/admin/Compliance";
import { SecurityOverview } from "./pages/admin/SecurityOverview";
import { Incidents } from "./pages/admin/Incidents";
import { IncidentDetail } from "./pages/admin/IncidentDetail";
import { Detections } from "./pages/admin/Detections";
import { SecurityIntegrations } from "./pages/admin/SecurityIntegrations";

function RequireSignIn({ children, admin = false }: { children: ReactNode; admin?: boolean }) {
  const { me, loading } = useSession();
  const location = useLocation();
  if (loading) return <Loading />;
  if (!me) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  if (admin && me.consoleRole === "USER") return <Navigate to="/" replace />;
  return <>{children}</>;
}

export function App() {
  return (
    <BrowserRouter>
      <SessionProvider>
        <Routes>
          <Route path="/login" element={<SignIn />} />
          <Route path="/activate" element={<Activate />} />
          <Route path="/reset-password" element={<Activate reset />} />
          <Route path="/signin/blocked" element={<Blocked />} />
          <Route path="/playground" element={<Playground />} />
          <Route path="/playground/callback" element={<PlaygroundCallback />} />
          <Route element={<RequireSignIn><AppShell /></RequireSignIn>}>
            <Route index element={<Home />} />
            <Route path="requests" element={<RequestAccess />} />
            <Route path="approvals" element={<Approvals />} />
            <Route path="reviews" element={<Reviews />} />
            <Route path="team" element={<Team />} />
            <Route path="security" element={<Security />} />
            <Route path="admin" element={<RequireSignIn admin><Overview /></RequireSignIn>} />
            <Route path="admin/identities" element={<RequireSignIn admin><Identities /></RequireSignIn>} />
            <Route path="admin/identities/:id" element={<RequireSignIn admin><IdentityDetail /></RequireSignIn>} />
            <Route path="admin/applications" element={<RequireSignIn admin><Applications /></RequireSignIn>} />
            <Route path="admin/applications/:id" element={<RequireSignIn admin><ApplicationDetail /></RequireSignIn>} />
            <Route path="admin/lifecycle" element={<RequireSignIn admin><Lifecycle /></RequireSignIn>} />
            <Route path="admin/policies" element={<RequireSignIn admin><Policies /></RequireSignIn>} />
            <Route path="admin/governance" element={<RequireSignIn admin><Governance /></RequireSignIn>} />
            <Route path="admin/campaigns/:id" element={<RequireSignIn admin><CampaignDetail /></RequireSignIn>} />
            <Route path="admin/logs" element={<RequireSignIn admin><Logs /></RequireSignIn>} />
            <Route path="admin/workloads" element={<RequireSignIn admin><Workloads /></RequireSignIn>} />
            <Route path="admin/workloads/:id" element={<RequireSignIn admin><WorkloadDetail /></RequireSignIn>} />
            <Route path="admin/compliance" element={<RequireSignIn admin><Compliance /></RequireSignIn>} />
            <Route path="admin/settings" element={<RequireSignIn admin><Settings /></RequireSignIn>} />
            <Route path="admin/security" element={<RequireSignIn admin><SecurityOverview /></RequireSignIn>} />
            <Route path="admin/security/incidents" element={<RequireSignIn admin><Incidents /></RequireSignIn>} />
            <Route path="admin/security/incidents/:id" element={<RequireSignIn admin><IncidentDetail /></RequireSignIn>} />
            <Route path="admin/security/detections" element={<RequireSignIn admin><Detections /></RequireSignIn>} />
            <Route path="admin/security/integrations" element={<RequireSignIn admin><SecurityIntegrations /></RequireSignIn>} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </SessionProvider>
    </BrowserRouter>
  );
}
