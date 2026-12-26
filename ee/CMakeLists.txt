# Optional extra modules (formerly the "Enterprise Edition" directory).
#
# The CE/EE split was dissolved in 0.8.0: everything in this project is
# MIT-licensed, including the modules here. Add new optional modules as
# sources/libraries below and wire them into nftmc-api or standalone tools.
#
# The commercial edition gate (ee_license.c/h) was removed with the split.

# Link smoke test: verifies the shared-library surface is usable from an
# out-of-tree-style consumer (mirrors the old nftmc-ee-smoke SDK check).
add_executable(nftmc-ee-smoke ee_smoke.c)
target_link_libraries(nftmc-ee-smoke PRIVATE nftmc_shared)
add_test(NAME ee_smoke COMMAND nftmc-ee-smoke)
