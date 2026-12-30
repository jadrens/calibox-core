import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { App } from './App';

import './styles/app.css';

const container = document.getElementById('app');
if (!container) {
  throw new Error('Missing #app root element');
}

const root = createRoot(container);

if (import.meta.env.MODE === 'demo') {
  void import('./demo').then(({ installDemoBackend }) => {
    installDemoBackend();
    root.render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
  });
} else {
  root.render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
