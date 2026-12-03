import { createLaunchHandler } from '../lib/launch.js';

export default {
  fetch: createLaunchHandler({
    async getSandbox(options) {
      const { Sandbox } = await import('@vercel/sandbox');
      return Sandbox.get(options);
    },
  }),
};
