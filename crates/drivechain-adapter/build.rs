use std::{env, io, path::PathBuf};

const REQUIRED_WELL_KNOWN_PROTOS: [&str; 1] = ["google/protobuf/wrappers.proto"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = PathBuf::from("../../work/upstream-proto/proto");
    let protoc_include = env::var_os("PROTOC_INCLUDE")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("PROTOC_INCLUDE must name the protoc include directory"))?;
    if !protoc_include.is_dir() {
        return Err(io::Error::other(format!(
            "PROTOC_INCLUDE is not a directory: {}",
            protoc_include.display()
        ))
        .into());
    }
    for relative in REQUIRED_WELL_KNOWN_PROTOS {
        let required = protoc_include.join(relative);
        if !required.is_file() {
            return Err(io::Error::other(format!(
                "PROTOC_INCLUDE is missing required well-known proto: {}",
                required.display()
            ))
            .into());
        }
        println!("cargo:rerun-if-changed={}", required.display());
    }
    println!("cargo:rerun-if-env-changed=PROTOC_INCLUDE");
    println!(
        "cargo:rerun-if-changed={}",
        proto_root
            .join("cusf/mainchain/v1/validator.proto")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        proto_root.join("cusf/mainchain/v1/wallet.proto").display()
    );
    tonic_prost_build::configure().compile_protos(
        &[
            proto_root.join("cusf/mainchain/v1/validator.proto"),
            proto_root.join("cusf/mainchain/v1/wallet.proto"),
        ],
        &[proto_root, protoc_include],
    )?;
    Ok(())
}
