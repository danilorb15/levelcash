import "jsr:@supabase/functions-js/edge-runtime.d.ts";

Deno.serve((_req: Request) => new Response("integration_removed", {
  status: 410,
  headers: { "Content-Type": "text/plain; charset=utf-8" },
}));
