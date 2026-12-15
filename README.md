# J2SW HE BGP Prefix Checker

Check Hurricane Electric’s generated filter and published router snapshots for an IPv4 or IPv6 prefix. Enter the ASN that sends the route to HE. Select a neighbor IP to check the received-routes snapshot for that connection.

The primary app runs at [he-prefix-checker.j2sw.com](https://he-prefix-checker.j2sw.com/). GitHub Pages uses the same Worker for lookups.

## Deploy

1. Create the GitHub repository and put these files on `main`. GitHub Pages publishes the frontend through the checked-in workflow.
2. In Cloudflare **Workers & Pages**, create a Worker from this GitHub repo. Use the repo root, production branch `main`, and deploy command `npx wrangler deploy`. Use `j2sw-he-bgp-prefix-checker` as the Worker name to match `wrangler.jsonc`. Copy its HTTPS origin.
3. In GitHub, open **Settings → Secrets and variables → Actions → Variables**. Set the repository variable `HE_WORKER_URL` if deploying to a different Worker origin. The workflow defaults to `https://he-prefix-checker.j2sw.com`. This value is public and contains no token.
4. Under **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**. Run **Actions → Deploy to GitHub Pages → Run workflow** on `main`.
5. At the published Pages URL, check `74.188.242.0/24` with `AS17303`. Open neighbor `184.105.92.245` to verify the received-routes lookup.

The Worker allows browser lookups from `https://j2sw.github.io`. For a custom Pages domain, set `PAGES_ORIGIN` in `wrangler.jsonc` to that site's HTTPS origin before deploying the Worker.

## Build and test

Use Node 24. Run `npm test` to exercise the filter parser and example lookups with sampled HE responses. Run `npm run build` to generate the static site in `dist/`. Set `HE_WORKER_URL` in the build environment for live lookups.
