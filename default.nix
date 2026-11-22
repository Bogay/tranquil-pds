{
  lib,
  rustPlatform,
  pkg-config,
  openssl,
  zstd,
  sqlite,
  protobuf,
}: let
  toml = (lib.importTOML ./Cargo.toml).workspace.package;
in rustPlatform.buildRustPackage {
  pname = "tranquil-pds";
  inherit (toml) version;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.intersection (lib.fileset.fromSource (lib.sources.cleanSource ./.)) (
      lib.fileset.unions [
        ./Cargo.toml
        ./Cargo.lock
        ./crates
      	./.sqlx
      	./migrations
      ]
    );
  };

  nativeBuildInputs = [
    pkg-config
    protobuf
  ];

  buildInputs = [
    openssl
    zstd
    sqlite
  ];

  cargoLock = {
    lockFile = ./Cargo.lock;
    allowBuiltinFetchGit = true;
  };

  doCheck = false;

  meta = {
    license = lib.licenses.agpl3Plus;
    mainProgram = "tranquil-server";
  };
}
