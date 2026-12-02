import { Suspense, lazy, useState, useEffect } from 'react'
import { AuthProvider, useAuth } from './contexts/AuthContext'
import { BadgeRow, type Badge } from './components/BadgeCard'
import IOCSearch from './components/IOCSearch'
import { GotecLogo } from './components/OrionLogo'
import ChangePasswordButton from './components/ChangePassword'

// Tras un despliegue, una pestaña abierta puede pedir pantallas (chunks) que ya no existen y quedaría en blanco.
// Si pasa, recargamos una sola vez para traer la versión nueva.
function lazyRetry<T extends { default: React.ComponentType<any> }>(load: () => Promise<T>) { // eslint-disable-line @typescript-eslint/no-explicit-any
  return lazy(() => load().then(m => {
    try { sessionStorage.removeItem('chunk_reload') } catch { /* ok */ }
    return m
  }).catch(err => {
    try {
      if (!sessionStorage.getItem('chunk_reload')) {
        sessionStorage.setItem('chunk_reload', '1')
        window.location.reload()
        return new Promise<T>(() => {})
      }
    } catch { /* ok */ }
    throw err
  }))
}

const AuthPage        = lazyRetry(() => import('./components/AuthPage'))
const AdminPanel      = lazyRetry(() => import('./components/AdminPanel'))
const GlobalOverview  = lazyRetry(() => import('./components/GlobalOverview'))
const ThreatGraphView = lazyRetry(() => import('./components/ThreatGraphView'))
const AICopilot       = lazyRetry(() => import('./components/AICopilot'))
const ATTCKMatrix     = lazyRetry(() => import('./components/ATTCKMatrix'))
const ThreatTimeline  = lazyRetry(() => import('./components/ThreatTimeline'))
const IOCIOABoard     = lazyRetry(() => import('./components/IOCIOABoard'))
const IntelFeed       = lazyRetry(() => import('./components/IntelFeed'))
const SandboxLab      = lazyRetry(() => import('./components/SandboxLab'))
const ChallengeArena  = lazyRetry(() => import('./components/ChallengeArena'))
const CTIToolkit      = lazyRetry(() => import('./components/CTIToolkit'))
const LogIngest       = lazyRetry(() => import('./components/LogIngest'))
const FusionEngine    = lazyRetry(() => import('./components/FusionEngine'))
const MilestoneBar    = lazyRetry(() => import('./components/MilestoneBar'))
const GlobalAnnouncements = lazyRetry(() => import('./components/GlobalAnnouncements'))
const IntelWall       = lazyRetry(() => import('./components/IntelWall'))
const StudentBoard    = lazyRetry(() => import('./components/StudentBoard'))

type ViewId = 'overview' | 'graph' | 'copilot' | 'attack' | 'timeline' | 'ioc' | 'feeds' | 'toolkit' | 'sandbox' | 'retos' | 'logs' | 'fusion' | 'wall' | 'board'

const NAV: { id: ViewId; label: string; tag?: string; icon: string; group?: string }[] = [
  { id: 'overview',  label: 'Threat Overview',  icon: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',                                                         group: 'Plataforma' },
  { id: 'graph',     label: 'Threat Graph',     icon: 'M12 5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM5 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM19 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM12 5l-5.5 9.5M12 5l5.5 9.5', group: 'Plataforma' },
  { id: 'copilot',   label: 'AI Copilot',        icon: 'M9 3H5a2 2 0 0 0-2 2v4m6-6h10a2 2 0 0 1 2 2v4M9 3v18m0 0h10a2 2 0 0 0 2-2V9M9 21H5a2 2 0 0 1-2-2V9m0 0h18', tag: 'AI', group: 'Plataforma' },
  { id: 'attack',    label: 'ATT&CK Matrix',    icon: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',                                                                  group: 'Plataforma' },
  { id: 'timeline',  label: 'Timeline',         icon: 'M3 12h18M3 6h18M3 18h18',                                                                                      group: 'Plataforma' },
  { id: 'ioc',       label: 'IOC / IOA Board',  icon: 'M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z',               group: 'Plataforma' },
  { id: 'feeds',     label: 'Intel Feeds',      icon: 'M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16M5 20a1 1 0 1 0 0-2 1 1 0 0 0 0 2z',                                group: 'Plataforma' },
  { id: 'toolkit',   label: 'CTI Toolkit',      icon: 'M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.7-3.7a6 6 0 0 1-7.7 7.7l-6.4 6.4a2.1 2.1 0 0 1-3-3l6.4-6.4a6 6 0 0 1 7.7-7.7z', tag: 'CTI', group: 'Plataforma' },
  { id: 'sandbox',   label: 'Sandbox Lab',      icon: 'M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3', tag: 'LAB', group: 'Educación' },
  { id: 'retos',     label: 'Mis Retos',        icon: 'M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2M9 5a2 2 0 0 0 2 2h2a2 2 0 0 0 2-2M9 5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2m-6 9l2 2 4-4', tag: 'RETO', group: 'Educación' },
  { id: 'board',     label: 'Mi Tablero',       icon: 'M3 3v18h18M7 14l4-4 3 3 5-6', tag: 'NUEVO', group: 'Educación' },
  { id: 'wall',      label: 'Muro de Inteligencia', icon: 'M4 5h16v14H4zM4 10h16M10 10v9', tag: 'NUEVO', group: 'Educación' },
  { id: 'logs',      label: 'Log Ingest',       icon: 'M4 7h16M4 12h16M4 17h10', tag: 'LIVE', group: 'Ingesta' },
  { id: 'fusion',    label: 'Motor de Fusión',  icon: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', tag: 'RC', group: 'Ingesta' },
]

function NavIcon({ d }: { d: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"
         strokeLinecap="round" strokeLinejoin="round" className="w-4 h-4 shrink-0">
      <path d={d} />
    </svg>
  )
}

function Clock() {
  const [t, setT] = useState(new Date())
  useEffect(() => {
    const id = setInterval(() => setT(new Date()), 1000)
    return () => clearInterval(id)
  }, [])
  return (
    <span className="font-mono text-xs tabular-nums text-slate-500">
      {t.toLocaleTimeString('es-MX', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
    </span>
  )
}

const API_URL = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8000'

function LoadingPanel({ label = 'Cargando módulo' }: { label?: string }) {
  return (
    <div className="min-h-[320px] flex items-center justify-center">
      <div className="flex items-center gap-3 rounded-lg border px-4 py-3"
           style={{ background: 'rgba(16,19,11,0.86)', borderColor: 'rgba(255,255,255,0.06)' }}>
        <div className="w-4 h-4 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin" />
        <span className="text-xs font-mono text-slate-500">{label}</span>
      </div>
    </div>
  )
}

function Shell() {
  const { user, logout, token } = useAuth()
  const [view,      setView]      = useState<ViewId>('overview')
  const [adminMode, setAdminMode] = useState(true)   // el admin entra directo a su panel; "Salir del panel" lo lleva a la vista normal
  const [myBadges,  setMyBadges]  = useState<Badge[]>([])
  const [teamBadges, setTeamBadges] = useState<Badge[]>([])

  const [fusionOk, setFusionOk] = useState(false)
  const [auroraOn, setAuroraOn] = useState(true)
  useEffect(() => {
    fetch(`${API_URL}/config/features`)
      .then(r => r.ok ? r.json() : null).then(d => { if (d) setAuroraOn(d.aurora !== false) }).catch(() => {})
  }, [])
  useEffect(() => {
    if (!token) return
    fetch(`${API_URL}/student/fusion-access`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : { enabled: false }).then(d => setFusionOk(Boolean(d.enabled))).catch(() => {})
  }, [token])

  useEffect(() => {
    if (!token || user?.role === 'admin') return
    fetch(`${API_URL}/student/badges`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : [])
      .then(setMyBadges)
      .catch(() => {})
    fetch(`${API_URL}/student/team-badges`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : [])
      .then(setTeamBadges)
      .catch(() => {})
  }, [token, user?.role])

  // Admin goes straight to admin panel on first login
  const isAdmin = user?.role === 'admin'
  const isPrivileged = ['admin', 'instructor', 'senior_analyst', 'analyst'].includes(user?.role ?? '')
  const visibleNav = NAV.filter(item =>
    (isPrivileged || item.id !== 'feeds') && (isPrivileged || fusionOk || item.id !== 'fusion') && (isPrivileged || item.id !== 'copilot') && (auroraOn || isAdmin || item.id !== 'board')
  )
  const activeView = visibleNav.some(item => item.id === view) ? view : 'overview'

  if (isAdmin && adminMode) {
    return (
      <Suspense fallback={<LoadingPanel label="Cargando panel admin" />}>
        <AdminPanel onExitAdmin={() => setAdminMode(false)} />
      </Suspense>
    )
  }

  const renderView = () => {
    switch (activeView) {
      case 'overview':  return <GlobalOverview />
      case 'graph':     return <ThreatGraphView />
      case 'copilot':   return <AICopilot />
      case 'attack':    return <ATTCKMatrix />
      case 'timeline':  return <ThreatTimeline />
      case 'ioc':       return <IOCIOABoard />
      case 'feeds':     return <IntelFeed />
      case 'toolkit':   return <CTIToolkit />
      case 'sandbox':   return <SandboxLab />
      case 'retos':     return <ChallengeArena />
      case 'logs':      return <LogIngest />
      case 'fusion':    return <FusionEngine />
      case 'wall':      return <IntelWall />
      case 'board':     return <StudentBoard />
    }
  }

  const groups = [...new Set(visibleNav.map(n => n.group))]

  return (
    <div className="flex h-screen text-white overflow-hidden" style={{ background: '#0e110a' }}>

      {/* ══ Sidebar ════════════════════════════════════════════════════════ */}
      <aside className="w-56 shrink-0 flex flex-col border-r"
             style={{ background: 'rgba(16,19,11,0.97)', borderColor: 'rgba(255,255,255,0.05)' }}>

        <div className="h-14 flex items-center gap-3 px-4 border-b" style={{ borderColor: 'rgba(255,255,255,0.05)' }}>
          <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0"
               style={{ background: 'rgba(212,189,85,0.12)', boxShadow: '0 0 16px rgba(212,189,85,0.25)' }}>
            <svg viewBox="0 0 24 24" className="w-4 h-4 text-cyan-400" fill="none" stroke="currentColor" strokeWidth="2">
              <polygon points="12 2 2 7 12 12 22 7 12 2" />
              <polyline points="2 17 12 22 22 17" />
              <polyline points="2 12 12 17 22 12" />
            </svg>
          </div>
          <div className="min-w-0">
            <p className="text-sm font-bold text-white leading-none">CTI Nexus</p>
            <p className="text-[9px] font-mono text-slate-600 tracking-widest mt-0.5">INTELLIGENCE OS</p>
          </div>
        </div>
        <div className="flex items-center justify-center px-4 py-2.5 border-b" style={{ borderColor: 'rgba(255,255,255,0.05)' }}>
          <GotecLogo height={26} />
        </div>

        <nav className="flex-1 px-2 py-3 space-y-0.5 overflow-y-auto">
          {groups.map(group => (
            <div key={group}>
              <p className="text-[9px] font-bold text-slate-700 tracking-widest px-3 py-2 uppercase">{group}</p>
              {visibleNav.filter(n => n.group === group).map(item => {
                const active = activeView === item.id
                return (
                  <button key={item.id} onClick={() => setView(item.id)}
                          className="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs transition-all group"
                          style={active ? {
                            background: 'rgba(212,189,85,0.08)',
                            borderLeft: '2px solid #d4bd55',
                            paddingLeft: '10px',
                            color: '#d4bd55',
                          } : {
                            color: '#5f6646',
                            borderLeft: '2px solid transparent',
                          }}>
                    <span className={active ? 'text-cyan-400' : 'text-slate-700 group-hover:text-slate-500'}>
                      <NavIcon d={item.icon} />
                    </span>
                    <span className={`font-medium truncate ${active ? '' : 'group-hover:text-slate-300'}`}>
                      {item.label}
                    </span>
                    {item.tag && (
                      <span className="ml-auto text-[9px] font-bold px-1.5 py-0.5 rounded shrink-0"
                            style={
                              item.id === 'sandbox' ? { background: 'rgba(74,222,128,0.12)',   color: '#4ade80' }
                            : item.id === 'retos'   ? { background: 'rgba(250,204,21,0.12)',   color: '#facc15' }
                            : item.id === 'logs'    ? { background: 'rgba(239,68,68,0.12)',    color: '#f87171' }
                            : item.id === 'fusion'  ? { background: 'rgba(239,68,68,0.18)',    color: '#ef4444' }
                            :                         { background: 'rgba(147,169,84,0.15)', color: '#93a954' }
                            }>
                        {item.tag}
                      </span>
                    )}
                  </button>
                )
              })}
            </div>
          ))}
        </nav>

        {/* User + status */}
        <div className="px-4 py-3 border-t space-y-2" style={{ borderColor: 'rgba(255,255,255,0.05)' }}>
          {user && (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-xs text-slate-400 truncate">{user.name}</p>
                  <p className="text-[9px] text-slate-700 truncate">{user.email}</p>
                </div>
                <button onClick={logout}
                        className="text-[9px] text-slate-700 hover:text-slate-500 shrink-0 px-1.5 py-1 rounded transition-colors"
                        style={{ border: '1px solid rgba(255,255,255,0.06)' }}>
                  Salir
                </button>
              </div>
              <ChangePasswordButton className="w-full" />
              {isAdmin && (
                <button onClick={() => setAdminMode(true)}
                        className="w-full text-[10px] font-bold py-1.5 rounded-lg transition-all"
                        style={{ background: 'rgba(249,115,22,0.12)', border: '1px solid rgba(249,115,22,0.3)', color: '#f97316' }}>
                  ⚙ Panel de Admin
                </button>
              )}
            </div>
          )}
          {myBadges.length > 0 && (
            <div className="space-y-1">
              <p className="text-[9px] text-slate-700 uppercase tracking-wider font-bold">
                Mis insignias ({myBadges.length})
              </p>
              <BadgeRow badges={myBadges} downloadable />
            </div>
          )}
          {teamBadges.length > 0 && (
            <div className="space-y-1">
              <p className="text-[9px] text-slate-700 uppercase tracking-wider font-bold">
                Mis insignias grupales ({teamBadges.length})
              </p>
              <BadgeRow badges={teamBadges} downloadable />
            </div>
          )}
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-green-400 shrink-0 animate-pulse"
                  style={{ boxShadow: '0 0 6px #4ade80' }} />
            <span className="text-xs text-slate-500">Operativo · 3 fuentes</span>
          </div>
          <p className="text-[9px] font-mono text-slate-700">v3.1 · CTI Nexus Platform</p>
        </div>
      </aside>

      {/* ══ Main ═══════════════════════════════════════════════════════════ */}
      <div className="flex-1 flex flex-col overflow-hidden min-w-0">

        <header className="h-14 flex items-center justify-between px-6 border-b shrink-0"
                 style={{ background: 'rgba(16,19,11,0.85)', backdropFilter: 'blur(20px)', borderColor: 'rgba(255,255,255,0.05)' }}>
          <div>
            <p className="text-sm font-semibold text-slate-200">
              {NAV.find(n => n.id === activeView)?.label}
            </p>
            <p className="text-[10px] text-slate-600 font-mono">CTI Nexus · Enterprise Cyber Intelligence</p>
          </div>
          <div className="flex items-center gap-3">
            <IOCSearch onNavigate={v => setView(v as ViewId)} />
            <button className="relative p-2 rounded-lg border"
                    style={{ background: 'rgba(255,255,255,0.03)', borderColor: 'rgba(255,255,255,0.06)' }}>
              <svg viewBox="0 0 24 24" className="w-4 h-4 text-slate-500" fill="none" stroke="currentColor" strokeWidth="1.5">
                <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
                <path d="M13.73 21a2 2 0 0 1-3.46 0" />
              </svg>
              <span className="absolute top-1 right-1 w-1.5 h-1.5 bg-red-500 rounded-full" />
            </button>
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs"
                 style={{ background: 'rgba(74,222,128,0.06)', borderColor: 'rgba(74,222,128,0.2)', color: '#4ade80' }}>
              <span className="w-1.5 h-1.5 bg-green-400 rounded-full animate-pulse" />
              Live
            </div>
            <Clock />
          </div>
        </header>

        <Suspense fallback={null}><MilestoneBar /><GlobalAnnouncements /></Suspense>

        <main className="flex-1 overflow-y-auto p-5">
          {user?.password_expires_at && (
            <div className="mb-4 rounded-xl px-4 py-3 flex flex-wrap items-center gap-3"
                 style={{ background: 'rgba(250,204,21,0.08)', border: '1px solid rgba(250,204,21,0.4)' }}>
              <p className="flex-1 min-w-0 text-xs text-yellow-300">
                🔑 Estás usando una <b>contraseña temporal</b> que vence el{' '}
                {new Date(user.password_expires_at).toLocaleDateString('es-CO', { day: 'numeric', month: 'long' })}.
                Cámbiala ahora por una propia para no perder el acceso.
              </p>
              <ChangePasswordButton className="px-3" />
            </div>
          )}
          <Suspense fallback={<LoadingPanel />}>
            {renderView()}
          </Suspense>
        </main>
      </div>
    </div>
  )
}

function AppGate() {
  const { user, loading } = useAuth()
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center" style={{ background: '#0e110a' }}>
        <div className="w-6 h-6 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin" />
      </div>
    )
  }
  return user ? <Shell /> : (
    <Suspense fallback={<LoadingPanel label="Cargando acceso" />}>
      <AuthPage />
    </Suspense>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <AppGate />
    </AuthProvider>
  )
}
