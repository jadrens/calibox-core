import { lazy, Suspense } from 'react';
import { HashRouter, Navigate, Route, RouteObject, Routes, useRoutes } from 'react-router-dom';

import SideBar from '~/app/SideBar';
import { Head } from '~/components/shared/Head';
import Loading from '~/components/shared/Loading';
import { getLang } from '~/store/app';
import { connect } from '~/store/StateProvider';
import type { State } from '~/store/types';

import styles from '../App.module.scss';
import ProxiesPage from '../pages/ProxiesPage';

import APIDiscoveryContainer from './APIDiscoveryContainer';

const BackendPage = lazy(() => import('../pages/BackendPage'));
const CapturePage = lazy(() => import('../pages/CapturePage'));
const ConfigPage = lazy(() => import('../pages/ConfigPage'));
const ConnectionsPage = lazy(() => import('../pages/ConnectionsPage'));
const LogsPage = lazy(() => import('../pages/LogsPage'));
const RulesPage = lazy(() => import('../pages/RulesPage'));
const StatsPage = lazy(() => import('../pages/StatsPage'));
const StyleGuidePage = lazy(() => import('../pages/StyleGuidePage'));
const UsersPage = lazy(() => import('../pages/UsersPage'));

const routes = [
  { path: '/', element: <Navigate to="/proxies" replace /> },
  { path: '/proxies', element: <ProxiesPage /> },
  { path: '/dialers', element: <Navigate to="/proxies" replace /> },
  { path: '/rules', element: <RulesPage /> },
  { path: '/connections', element: <ConnectionsPage /> },
  { path: '/stats', element: <StatsPage /> },
  { path: '/stat', element: <Navigate to="/stats" replace /> },
  { path: '/capture', element: <CapturePage /> },
  { path: '/users', element: <UsersPage /> },
  { path: '/logs', element: <LogsPage /> },
  { path: '/configs', element: <ConfigPage /> },
  import.meta.env.DEV ? { path: '/style', element: <StyleGuidePage /> } : false,
  { path: '*', element: <Navigate to="/proxies" replace /> },
].filter(Boolean) as RouteObject[];

function DashboardRouterInner({ lang }: { lang: string }) {
  return (
    <>
      <APIDiscoveryContainer />
      <SideBar />
      <main className={styles.content} data-lang={lang}>
        <Suspense fallback={<Loading />}>{useRoutes(routes)}</Suspense>
      </main>
    </>
  );
}

const DashboardRouter = connect((s: State) => ({ lang: getLang(s) }))(DashboardRouterInner);

export function AppRouter() {
  return (
    <div className={styles.app}>
      <Head />
      <Suspense fallback={<Loading />}>
        <HashRouter>
          <Routes>
            <Route
              path="/backend"
              element={
                <main className={styles.content}>
                  <BackendPage />
                </main>
              }
            />
            <Route path="*" element={<DashboardRouter />} />
          </Routes>
        </HashRouter>
      </Suspense>
    </div>
  );
}
