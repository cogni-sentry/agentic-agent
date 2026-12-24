AgenticGuard Linux Guard-only compatibility archive

This archive is for controlled recovery and integration testing. It contains
Guard but not Desktop, optional runtime plugins, the current lifecycle services, or the full
installer. Use the complete AgenticGuard Linux .run package for a normal
installation.

Install with a terminal credential package:

   sudo ./AgenticGuard-<version>-linux-x86_64.run --package /path/terminal.agcred

Or provide PEM bundles and the management gateway:

   sudo ./AgenticGuard-<version>-linux-x86_64.run \
     --ca /path/ca-bundle.pem --mtls /path/mtls-client.pem \
     --gateway gateway.example:8443 --gateway-server-name gateway

Uninstall:

   sudo ./AgenticGuard-<version>-linux-x86_64.run --uninstall --yes

The local proxy listens on 127.0.0.1:18080 and the console is available at
http://127.0.0.1:18081/.
