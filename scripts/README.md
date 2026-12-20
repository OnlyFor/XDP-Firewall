The main [`install.sh`](../install.sh) script calls the build, installation and cleanup helpers. Run `make check-host` separately before deployment.

* [`check-host.sh`](./check-host.sh) reads preprocessed build settings from `make check-host` and checks the host without attaching XDP.

* [`build.sh`](./build.sh) - Builds the XDP Firewall tool.
* [`install.sh`](./install.sh) - Installs the XDP Firewall tool to system.
* [`clean.sh`](./clean.sh) - Cleans the XDP Firewall tool's build files.
* [`libxdp_build.sh`](./libxdp_build.sh) - Builds the LibXDP library.
* [`libxdp_install.sh`](./libxdp_install.sh) - Installs the bundled LibBPF and LibXDP libraries.
* [`libxdp_clean.sh`](./libxdp_clean.sh) - Cleans the LibXDP library's build files.
* [`objdump.sh`](./objdump.sh) - Dumps the XDP/BPF object file using `llvm-objdump` as assembly in `objdump.asm`.