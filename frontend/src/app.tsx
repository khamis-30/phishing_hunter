import { Component, lazy, Suspense, type ReactNode } from "react";
import { Navigate, Outlet, Route, Routes, useLocation } from "react-router";
import { Toaster } from "sonner";
import { Layout } from "./components/layout";
import { Button, Empty, Failure, Loaded, TooltipProvider } from "./components/ui";
import { useSession } from "./lib/session";
import { Invite, Login, Register } from "./pages/account";

const Overview = lazy(() => import("./pages/overview"));
const Threats = lazy(() => import("./pages/threats"));
const Investigation = lazy(() => import("./pages/investigation"));
const Scans = lazy(() => import("./pages/scans"));
const ScanDetail = lazy(() => import("./pages/scan"));
const Compare = lazy(() => import("./pages/compare"));
const Brands = lazy(() => import("./pages/brands"));
const BrandDetail = lazy(() => import("./pages/brand"));
const Settings = lazy(() => import("./pages/settings"));

class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Empty
        title="This page hit a problem"
        action={<Button onClick={() => location.reload()}>Reload the page</Button>}
      >
        Nothing was lost. If it keeps happening, tell your administrator what you were doing.
      </Empty>
    );
  }
}

function Private() {
  const session = useSession();
  const { pathname, search } = useLocation();
  if (session.data === null) return <Navigate to="/login" replace state={{ from: pathname + search }} />;
  if (session.error && !session.data)
    return <Failure error={session.error} retry={() => session.refetch()} />;
  return <Loaded query={session}>{() => <Layout />}</Loaded>;
}
const Page = () => {
  const { pathname } = useLocation();
  return (
    <Boundary key={pathname}>
      <Suspense fallback={<div role="status" aria-label="Loading" className="h-40" />}>
        <Outlet />
      </Suspense>
    </Boundary>
  );
};

export function App() {
  return (
    <TooltipProvider>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/invite" element={<Invite />} />
        <Route element={<Private />}>
          <Route element={<Page />}>
            <Route index element={<Overview />} />
            <Route path="/threats" element={<Threats />} />
            <Route path="/threats/:id" element={<Investigation />} />
            <Route path="/scans" element={<Scans />} />
            <Route path="/scans/:id" element={<ScanDetail />} />
            <Route path="/scans/:id/compare/:other" element={<Compare />} />
            <Route path="/brands" element={<Brands />} />
            <Route path="/brands/:id" element={<BrandDetail />} />
            <Route path="/settings" element={<Settings />} />
            <Route
              path="*"
              element={
                <Empty title="Page not found">Check the address, or use the menu to find your way.</Empty>
              }
            />
          </Route>
        </Route>
      </Routes>
      <Toaster
        theme="dark"
        position="bottom-right"
        toastOptions={{ style: { background: "#18243a", border: "1px solid #34466a", color: "#e7ecf4" } }}
      />
    </TooltipProvider>
  );
}
