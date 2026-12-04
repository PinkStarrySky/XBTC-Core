XBTC Core for Windows
=====================

XBTC Core validates the existing Bitcoin Knots Cash (XBTC) blockchain.
Start xbtc-qt.exe for the wallet or daemon/xbtcd.exe for a headless node.
The default data directory is %LOCALAPPDATA%\XBTC and the configuration
filename is xbtc.conf. Use a fresh directory when switching from Bitcoin
Knots Cash. Both clients use mainnet P2P port 8555 and RPC port 8556.
Assign distinct ports if you run both on one computer.

The source distribution includes the consensus, compatibility and migration
notes under doc/xbtc. The first synchronization reconstructs the chain and
unspent transaction outputs from genesis. Verify your backup and the chain
identity before connecting a wallet or pool backend.
