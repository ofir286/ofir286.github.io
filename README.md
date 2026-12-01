# ofir286.github.io

Source of https://ofir286.github.io/ — a static blog built with [Hugo](https://gohugo.io/) (extended) and the [PaperMod](https://github.com/adityatelange/hugo-PaperMod) theme, deployed with GitHub Actions.

## Layout

- `hugo.toml` — site config (menu, taxonomies, search, PaperMod params).
- `content/posts/` — articles. `content/about.md`, `content/search.md`, `content/archives.md` — fixed pages.
- `archetypes/default.md` — template used by `hugo new`.
- `themes/PaperMod/` — theme, vendored (no submodule) from hugo-PaperMod master at commit `118119693d8b5ac211b939775678310973bcb232` (release v8.0 is incompatible with Hugo 0.158+: partial lookup error). To update, replace the directory with a newer snapshot and update this line.
- `.github/workflows/hugo.yml` — build and deploy; Hugo version pinned in `HUGO_VERSION` (0.170.1, extended).

## Writing a post

```
hugo new posts/<slug>.md
```

This creates `content/posts/<slug>.md` with `draft: true` and the standard section headings (Context, Setup, Walkthrough, Detection or Takeaways, Lab notes & safety, References). Fill in `title`, `tags`, `summary`, `description`, then write. Remove or rename headings that don't fit.

### Drafts

`draft: true` posts are excluded from the build. Preview them locally with `hugo server -D`. Set `draft: false` (or delete the line) to publish.

### Series

Put related posts in the same series by giving them the same `series` value:

```yaml
series: ["ETW activity correlation"]
```

The series index is at `/series/`; each series page lists its posts (newest first by default).

### Images and diagrams

Keep images next to the post using a page bundle: `content/posts/<slug>/index.md` plus the image files in the same folder, referenced as `![alt text](diagram.png)`. Always provide alt text. Prefer SVG or PNG for diagrams and screenshots.

### Code blocks

Use fenced blocks with a language tag (e.g. ```` ```json ````, ```` ```rust ````, ```` ```powershell ````, ```` ```cypher ````). Copy buttons are enabled globally. Use ```` ```text ```` for raw console or event output.

## Local preview

```
hugo server -D
```

Open http://localhost:1313/. A production build is `hugo --gc --minify` (output in `public/`, git-ignored).

## Publishing

Pushing to `main` triggers the workflow, which builds with Hugo extended and deploys `public/` via `actions/deploy-pages`. The workflow can also be run manually (Actions → Deploy site to Pages → Run workflow).

One-time GitHub setup:

1. Name the repository exactly `ofir286.github.io` (user site, served at the root URL).
2. Repository → Settings → Pages → Build and deployment → Source: **GitHub Actions**.
3. Push to `main`.

## Custom domain (later)

1. Set `baseURL` in `hugo.toml` to the new domain.
2. Settings → Pages → Custom domain, and add the DNS records GitHub lists there.
3. Optionally add a `static/CNAME` file containing the domain.
