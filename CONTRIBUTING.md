# Contributing

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages. The required format is:

```text
type(scope): description
```

Common types include `feat`, `fix`, `docs`, `build`, `ci`, `refactor`, `test`, and `chore`. Add `!` after the type or scope for a breaking change, or include a `BREAKING CHANGE:` footer.

Pull requests check every commit with commitlint. Merging conventional commits into `main` triggers semantic-release.
Subject capitalization, trailing periods, and header length are not restricted.

## Local checks

```text
dotnet test ScopeZero.slnx -c Release
```

The application registers dependencies in `src/ScopeZero.App/Shell/ServiceRegistration.cs`
using Microsoft.Extensions.DependencyInjection. Define public feature-service interfaces
in separate files and place their internal or private implementations in a `Private`
folder. Each feature view has its own scope, which is disposed when switching views;
the plugin host is shared for the application lifetime, while stateful process samplers
belong to individual views. Pure formatting and parsing helpers can remain static.

The release workflow tests and packages self-contained binaries for Windows x64 and Linux x64 before creating a GitHub release and attaching both archives.

## Manual releases

To retry a failed build before the tag is created, open **Actions**, select **release**, and choose **Run workflow** on `main`. A release is created only when there are unreleased conventional commits. If publishing fails after the tag is created, inspect the workflow log and any draft release; a rerun will not recreate that release automatically.

The first release is `1.0.0`. After that, breaking changes produce a major version, `feat` produces a minor version, and other conventional commit types produce a patch version. Release notes are generated from the commits.