import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@lwcc/ui/tokens/md-sys-bridge.css';
import { AdminApp } from './AdminApp.tsx';
import './styles.css';
// Chartroom Orbit：lw-tokens（三色板 + Fraunces/Atkinson/Chivo）与 lw-dashboard 壳样式。
import './lw-tokens.css';
import './lw-dashboard.css';

createRoot(document.getElementById('root')!).render(<StrictMode><AdminApp /></StrictMode>);
