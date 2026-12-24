AgenticGuard macOS Guard-only compatibility archive

This archive is for controlled recovery and integration testing. It contains
Guard binaries but not Desktop, the current lifecycle controller, runtime
collectors, or the uninstaller. Use the full AgenticGuard macOS package for a
normal installation.

Install with a terminal credential package:

   sudo ./install.sh --package /path/terminal.agcred

Or provide PEM bundles and the management gateway:

   sudo ./install.sh --ca /path/ca-bundle.pem \
     --mtls /path/mtls-client.pem \
     --gateway gateway.example:8443 --gateway-server-name gateway

The local proxy listens on 127.0.0.1:18080 and the console is available at
http://127.0.0.1:18081/.
