# Extending nftable-missioncontrol

The core (MIT-licensed) is designed to be consumed by out-of-tree modules
without forking it. Optional in-tree modules live in `ee/` — a historical
directory name from the dissolved CE/EE split; everything there is MIT like
the rest of the project. External modules can include the core headers and
link the generated SDK.

## Build the SDK

From a built checkout:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
./deploy/make-sdk.sh /opt/nftmc-sdk
```

`make-sdk.sh` installs the headers, the static libraries and a CMake package.
The SDK is generated output; do not commit it.

## SDK layout

```
/opt/nftmc-sdk/
├── include/nftmc/*.h              # all core headers, flattened
├── lib/libnftmc_*.a              # core, firewall, cluster, policy, ...
└── lib/cmake/nftmc/
    ├── nftmcConfig.cmake
    └── nftmcConfigVersion.cmake
```

Header names must stay unique across modules, because the SDK flattens them
into one include directory. Keep `#include "module.h"` style includes.

## Consume it from an out-of-tree module

```cmake
cmake_minimum_required(VERSION 3.16)
project(my-nftmc-module LANGUAGES C)
set(CMAKE_C_STANDARD 17)

list(APPEND CMAKE_PREFIX_PATH "/opt/nftmc-sdk")
find_package(nftmc CONFIG REQUIRED)

add_library(my_module STATIC my_module.c)
target_link_libraries(my_module PUBLIC nftmc::sdk)
```

The imported `nftmc::sdk` target carries:

- `NFTMC_INCLUDE_DIR` (`<prefix>/include/nftmc`),
- every core static library, wrapped in `--start-group`/`--end-group`,
- OpenSSL, MariaDB Connector/C, `pthread` and `m`.

CMake also defines `NFTMC_SDK_PREFIX`, `NFTMC_LIB_DIR` and `nftmc_VERSION`.

## Rules

- Out-of-tree modules link the SDK; they do not copy core source.
- Pin a core tag in module CI and record the compatible core version in every
  module release.
- Treat the SDK headers as a public API: breaking changes need a core minor
  or major version bump.
- Secrets and customer data never enter the repository or the SDK.

## Versioning

The project uses semantic versioning. Modules declare the core range they
support (for example `nftmc >= 0.8 < 0.9`) and ship their own version on top.
