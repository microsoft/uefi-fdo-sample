fn main() {
    println!("cargo:rustc-check-cfg=cfg(uefi_filesystem)");
    println!("cargo:rustc-cfg=uefi_filesystem");
	println!("cargo:rustc-link-search=native=c:\\dev\\lib");
	println!("cargo:rustc-link-lib=static=BaseLib");
	println!("cargo:rustc-link-lib=static=BaseMemoryLib");
	println!("cargo:rustc-link-lib=static=UefiMemoryLib");
	println!("cargo:rustc-link-lib=static=BaseCryptLib");
	println!("cargo:rustc-link-lib=static=BaseDebugPrintErrorLevelLib");
    println!("cargo:rustc-link-lib=static=UefiDebugLibConOut");
	println!("cargo:rustc-link-lib=static=UefiBootServicesTableLib");
	println!("cargo:rustc-link-lib=static=UefiRuntimeServicesTableLib");
	println!("cargo:rustc-link-lib=static=BasePrintLib");
	println!("cargo:rustc-link-lib=OpensslLibFull");
	println!("cargo:rustc-link-lib=static=StackCheckFailureHookLibNull");
	println!("cargo:rustc-link-lib=static=StackCheckLib");
	println!("cargo:rustc-link-lib=static=StackCheckLibNull");
	println!("cargo:rustc-link-lib=static=UefiShellCEntryLib");
	println!("cargo:rustc-link-lib=static=UefiLib");
	println!("cargo:rustc-link-lib=static=UefiMemoryAllocationLib");
	println!("cargo:rustc-link-lib=static=UefiApplicationEntryPoint");
	println!("cargo:rustc-link-lib=static=BaseRngLib");

    //AppHttpLib and it's dependent libraries.
	println!("cargo:rustc-link-lib=static=UefiDevicePathLib");
	println!("cargo:rustc-link-lib=static=DxeHttpLib");
	println!("cargo:rustc-link-lib=static=DxeNetLib");
	println!("cargo:rustc-link-lib=static=AppHttpLib");	
	println!("cargo:rustc-link-lib=static=Tpm2CommandLib");
    println!("cargo:rustc-link-lib=static=Tpm2DeviceLibTcg2");
    println!("cargo:rustc-link-lib=static=BaseCryptLib");
}