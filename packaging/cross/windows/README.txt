AgenticGuard Windows Guard-only compatibility archive

This archive is for controlled recovery and integration testing. It contains
Guard but not Desktop, optional runtime plugins, the current lifecycle scripts, or the full
installer. Use the complete AgenticGuard Windows setup for a normal
installation.

Extract this ZIP, open an elevated PowerShell, and install with a terminal
credential package:

   .\install.ps1 -PackageFile C:\path\terminal.agcred

Or provide PEM bundles and the management gateway:

   .\install.ps1 -CAFile C:\path\ca-bundle.pem `
     -MTLSFile C:\path\mtls-client.pem `
     -Gateway gateway.example:8443 -GatewayServerName gateway

The local proxy listens on 127.0.0.1:18080 and the console is available at
http://127.0.0.1:18081/.
