import {
  AppShell,
  ThemeProvider,
  ThemeToggle,
  Toaster,
  UiLinkProvider,
  type SidebarNavGroup,
  type UiLinkComponent,
} from "@braedonsaunders/appkit-ui";
import { Activity, Globe, LayoutDashboard, Network, Plug, ScrollText, Server, Shield } from "lucide-react";
import { Link, Route, Routes, useLocation } from "react-router-dom";
import { isMock } from "./api";
import { Domains } from "./pages/Domains";
import { Flows } from "./pages/Flows";
import { Hosts } from "./pages/Hosts";
import { Logs } from "./pages/Logs";
import { Overview } from "./pages/Overview";
import { Plugins } from "./pages/Plugins";
import { Security } from "./pages/Security";
import { TrafficMap } from "./pages/TrafficMap";

export const NAV: SidebarNavGroup[] = [
  {
    label: "Observe",
    items: [
      { href: "/", label: "Overview", icon: <LayoutDashboard size={16} />, exact: true },
      { href: "/map", label: "Traffic Map", icon: <Network size={16} /> },
      { href: "/security", label: "Security", icon: <Shield size={16} /> },
    ],
  },
  {
    label: "Traffic",
    items: [
      { href: "/domains", label: "Domains & Ingress", icon: <Globe size={16} /> },
      { href: "/flows", label: "Flows", icon: <Activity size={16} /> },
    ],
  },
  { label: "Estate", items: [{ href: "/hosts", label: "Hosts & Devices", icon: <Server size={16} /> }] },
  {
    label: "System",
    items: [
      { href: "/logs", label: "Live Logs", icon: <ScrollText size={16} /> },
      { href: "/plugins", label: "Plugins & Agents", icon: <Plug size={16} /> },
    ],
  },
];

// react-router's Link takes `to`; appkit hands us `href`.
const RouterLink: UiLinkComponent = ({ href, children, ...rest }) => (
  <Link to={href} {...rest}>
    {children}
  </Link>
);

export function App() {
  const { pathname } = useLocation();
  return (
    <ThemeProvider defaultTheme="dark" enableSystem>
      <UiLinkProvider link={RouterLink}>
        <AppShell
          groups={NAV}
          pathname={pathname}
          brand={<span className="font-semibold">Wayline</span>}
          banner={isMock() ? <div className="bg-warning/20 px-4 py-1 text-center text-xs">Mock data</div> : undefined}
          sidebarFooter={<ThemeToggle />}
        >
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/domains" element={<Domains />} />
            <Route path="/map" element={<TrafficMap />} />
            <Route path="/security" element={<Security />} />
            <Route path="/flows" element={<Flows />} />
            <Route path="/hosts" element={<Hosts />} />
            <Route path="/logs" element={<Logs />} />
            <Route path="/plugins" element={<Plugins />} />
            <Route path="*" element={<Overview />} />
          </Routes>
        </AppShell>
        <Toaster />
      </UiLinkProvider>
    </ThemeProvider>
  );
}
