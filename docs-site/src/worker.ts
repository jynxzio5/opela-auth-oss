export interface Env {
  ASSETS: Fetcher;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Machine-readable endpoints stay exact paths from assets.
    if (url.pathname === "/llms.txt" || url.pathname === "/spec.json") {
      return env.ASSETS.fetch(request);
    }

    return env.ASSETS.fetch(request);
  },
};
