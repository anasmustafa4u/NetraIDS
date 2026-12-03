import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'
import HostedPreview from './HostedPreview.jsx'

const isHostedPreview = import.meta.env.MODE === 'vercel' && !import.meta.env.VITE_API_URL?.trim()

createRoot(document.getElementById('root')).render(
  <StrictMode>
    {isHostedPreview ? <HostedPreview /> : <App />}
  </StrictMode>,
)
