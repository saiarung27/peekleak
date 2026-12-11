# Security

## Reporting a problem in peekleak

If you find a way to make peekleak print a full secret, send requests other than `GET`/`HEAD`, fetch from a host the user didn't point it at, hang on crafted input, or be driven through its local web page, please report it privately through GitHub's "Report a vulnerability" button on this repository rather than in a public issue. Please include a minimal sample page or file that reproduces it.

## If peekleak found a leak in your app

1. Rotate the key at the provider first. Deleting it from your code does not help: copies of your old bundles live on in caches and archives.
2. Move the call that needed it to a server (a Supabase Edge Function, a Next.js route handler, a Cloudflare Worker) and keep the key there.
3. Re-run peekleak to confirm it's gone from what you serve.

## Using peekleak responsibly

Only check sites you own or have permission to test. Deep checks require proof of ownership for this reason.
