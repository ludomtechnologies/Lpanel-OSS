# Git repositories

Open **Git repositories** in the client panel and select a site. Create a repository and enable HTTPS clone and push when you're ready to use it remotely. The panel creates a private bare repository at `~/.lpanel-git/<repository-id>.git` and initializes its default branch as `main`.

Create a deploy key and copy it when the panel displays it. Use the repository's HTTPS clone URL with username `lpanel` and paste the key at the password prompt. Read-only keys can clone and fetch. Keys with push permission also need the push CSRF token shown when you create the key. Keep both values in your credential manager or CI secret store. Revoking the key disables both credentials.

To push, set the environment variable `LPANEL_GIT_CSRF_HEADER` to `X-CSRF-Token: <push CSRF token>` before running the push command.

```sh
git --config-env=http.extraHeader=LPANEL_GIT_CSRF_HEADER push origin main
```

For an existing push key, create a replacement in the panel or derive the CSRF token locally. Use lowercase hexadecimal HMAC-SHA256 with the full deploy key (`id.secret`) as the HMAC key and `lpanel-git-push-csrf:<repository-id>` as the UTF-8 message. The repository ID is the part of the clone URL before `.git`.

## Publish a site directory

Add a `.lpanel-deploy.json` file to the root of your repository and commit it to `main`. Select a directory containing the files you intend to serve.

```json
{
  "publish": "public"
}
```

Push `main`, then select **Deploy main**. To publish automatically, enable **Deploy when a key with deployment permission updates main** and create a push key with **Allow automatic deployments and execution as this hosting account** selected. Grant this permission only to a holder you trust to execute code with access to the account's sites, private repositories, and other files. Existing push keys require a new key with that grant to trigger deployments.

The panel publishes the selected committed directory to `git-<repository-name>/` under the site's active document root. A successful deployment replaces the previous release as a unit. If the worker is interrupted, the panel checks which attempt reached the live path before it records the outcome. The panel reports deployment failures separately from the Git push result.

The deployment script accepts a relative directory in the commit. The directory can contain ordinary files and subdirectories. Keep hidden files, symlinks, submodules, and build-time credentials outside the published tree. Build projects in CI before committing the files to serve.

Each client can run one Git transfer at a time across their hosting accounts. Each Git request and response is limited to 16 MiB. A deployment archive can contain up to 10,000 entries and occupy up to 64 MiB. Preparing a large history in smaller pushes can help with the request limit. A clone still has to fit the response limit.

**Retire repository** revokes remote access and moves the bare repository to `~/.lpanel-git/retired-<repository-id>.git`. The last release stays live. To reuse that site's deployment path for a new repository, move or remove the previous release through the file manager first.

HTTPS is the available Git transport. Git-over-SSH requires an account-scoped SSH interface, tracked with the jailed SSH work in R7.5.
