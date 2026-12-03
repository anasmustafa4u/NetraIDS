# React + Vite

This template provides a minimal setup to get React working in Vite with HMR and some ESLint rules.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Oxc](https://oxc.rs)
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the ESLint configuration

If you are developing a production application, we recommend using TypeScript with type-aware lint rules enabled. Check out the [TS template](https://github.com/vitejs/vite/tree/main/packages/create-vite/template-react-ts) for information on how to integrate TypeScript and [`typescript-eslint`](https://typescript-eslint.io) in your project.

## NetraIDS on Vercel

The live NetraIDS workspace serves this frontend and the FastAPI backend together from Vercel Sandbox. [Hosted workspace guide](../deploy/vercel/README.md)

### Standalone frontend deployment

Set the Vercel project root directory to `frontend`. The configuration builds the interactive research preview and renders the frozen development benchmark. The preview has no upload entry point.

For live analysis, build with `VITE_API_URL` set to an HTTPS FastAPI deployment compatible with NetraIDS. The API needs the trusted model artifacts, a long-lived worker, and writable results storage. Use the deployed dashboard’s origin in the API host’s cross-origin configuration. Follow the project’s deployment guide for the backend. [Backend deployment](../README.md#deploy-the-dashboard-and-api-with-compose)
