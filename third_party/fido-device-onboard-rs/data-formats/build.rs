// Upstream uses a host-side probe of OpenSSL here to decide whether the
// interoperable KDF parameters are supported. In the UEFI port that probe
// is irrelevant because:
//   * the cryptographic backend at runtime is EDK II's OpensslLib, not host
//     OpenSSL, so a host-side answer says nothing about the device;
//   * client-linuxapp performs the equivalent check at runtime via
//     fdo_data_formats::interoperable_kdf_available(), gated by the
//     `allow_noninteroperable_kdf` cfg.
//
fn main() { }
