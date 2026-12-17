fn main() {
    prost_build::compile_protos(&["proto/Provisioning.proto", "proto/DeviceName.proto", "proto/Messaging.proto"], &["proto"]).unwrap();
    println!("cargo:rerun-if-changed=proto");
}
