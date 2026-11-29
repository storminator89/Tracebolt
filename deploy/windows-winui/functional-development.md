# WinUI installer development

`Tracebolt.Installer` is a native WinUI 3 development host with a real Go
configuration review. It does not install, remove, or start the agent. This
is distinct from the sample-only `Tracebolt.Setup` design preview and does
not replace the existing Windows Setup distribution.

## Compile only

- Use the exact Go version in `go.mod`, Python 3, and LLVM-MinGW 23.1.6
  (UCRT). Verify the toolchain archive against its official [release asset
  digest](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261117).
- Build from a clean reviewed checkout. The output is a new folder outside
  the checkout and contains evidence plus one DLL and C header per target.
  For an explicitly local dirty tree add `--source-snapshot`; its source
  commit is only a base reference.
  ```text
  python3 -I -B deploy/windows-winui/build-dev-core.py --llvm-bin <verified-bin-directory> --source-commit <full-HEAD-sha> --output <new-output-directory>
  ```
- The script reproduces the legacy service payload build and manifest checks
  in an isolated copy, then compiles the corresponding Go C-ABI DLL for
  x64 and ARM64. It inspects PE architecture and exports and verifies the
  service/manifest bytes in each DLL. It accepts no personalized bootstrap,
  signer, elevation flag, upload destination, or target host.
- On Windows, restore with the app's exact .NET SDK and NuGet lock file,
  then build or publish before placing the matching developer DLL next to
  the app in the developer build folder. Run commands below from
  `deploy/windows-winui/Tracebolt.Installer`. For ARM64 use `-p:Platform=ARM64` with
  `--runtime win-arm64`.
  ```text
  dotnet restore Tracebolt.Installer.csproj -p:Platform=x64 --locked-mode --source https://api.nuget.org/v3/index.json
  dotnet publish Tracebolt.Installer.csproj -p:Platform=x64 --runtime win-x64 --configuration Release --no-restore --output <new-local-build-directory>
  ```
  Copy only the matching architecture's `Tracebolt.Setup.Core.dll`. Keep
  the complete self-contained folder together. Do not run it as administrator.
  Successful restore, C# API checks, and cross-compilation do not establish
  native XAML rendering, elevation, manager connectivity, or installation.

## Release gate, not a build switch

The developer host's manifest is `asInvoker`, and the Go bridge independently
refuses native mutations. A file hash, preview executable launched from an
administrator terminal, an elevated token alone, a command-line option, registry
toggle, or environment variable cannot authorize a release build.

A future approved same-process deployment can avoid adding IPC: stage a signed
publisher package through a managed distribution channel in an OS-protected
installation root, and run only a narrowly chosen entry point elevated after
explicit installation approval. Require enforceable user-mode code integrity on
all executable dependencies, including the Go bridge, CLR and WinUI baggage;
a signature on the outer EXE is not sufficient. Among plausible channels:

- **Signed MSI deployed by IT:** installs the full application tree per
  machine with restrictive inherited ACLs. This allows a familiar
  commercial installer and keeps the existing receipt-owned service
  behavior separate. The signed package, immutable stage and enterprise
  policy must cover the process's dependencies from its first instruction.
- **Signed managed MSIX:** rely on the real Windows package identity and
  enforced package integrity, not package identity for a writable external
  location. Validate target supported OS, publisher matching, managed
  sideload and elevation behavior; do not assume public Store approval for
  the required restricted capabilities. Do not silently convert the
  existing service into an MSIX service, which would change ownership and
  uninstall semantics.
- **Unsigned self-contained ZIP or loose admin EXE:** useful only for a
  non-elevated developer review. Never load these adjacent DLLs elevated
  from Downloads, a temporary directory, a network share or another
  user-writable location.

Any release architecture must fail closed on an unexpected signer or package,
unrecognized architecture, path redirection or writable stage. Enforce a safe
DLL dependency search starting before the managed host is loaded, and keep
private bootstrap/session inputs out of process arguments and logs. No custom
encryption or replacement of UAC is needed. Keep explicit scope, identity and
fingerprint comparisons, optional HTTP and renewal acknowledgements, and the
engine's retained-state semantics. The signed staging and acceptance gate is
not implemented here; do not substitute the developer DLL or approve any
privileged package on its evidence.

Official references: [Unpackaged WinUI
deployment](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/unpackage-winui-app)
· [Desktop application elevation](https://learn.microsoft.com/en-us/windows/win32/secbp/running-with-administrator-privileges/)
· [Windows DLL search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
· [MSIX containerization and package integrity](https://learn.microsoft.com/en-us/windows/msix/msix-containerization-overview).
