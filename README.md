# Netlink packet ethtool

The `netlink-packet-ethtool` crate parses and emits the Linux ethtool generic
netlink protocol into Rust data types. Its goal is to save users from reading
the kernel's ethtool netlink header and parsing raw attributes themselves.

The crate contains packet-level command, message, request header, bitset and
attribute definitions. To communicate with the kernel, use the
[`ethtool`](https://crates.io/crates/ethtool) crate.

License: MIT
