# Import your whole reference PDS to Tranquil

We've had many a request from hosters running a reference PDS for themselves and others, for us to add a way for them to simply turn off their ref PDS, run a script, then turn on what-is-now-a Tranquil PDS. This script now exists!

Here is how to run said script:

## Prerequisites

- You will need an up-to-date reference PDS, or should I say that the files and SQL migrations of your ref PDS on disk must have been running the latest version of the ref PDS when it gets turned off in prep for the import.
- **A backup of everything involved.**
- A binary of Tranquil PDS, compiled raw or from nix or in a container or some method of your choosing.
- A config for the new incoming Tranquil instance, made to your liking from example.toml or however else. Choose your tech choices such as object storage vs disk for blobs, postgres vs embedded for the DB. Create the `secrets.master_key` as per normal Tranquil installation.

BE WARE of what *doesn't* get imported today:
- Spaces and permissioned data alpha: Tranquil hasn't got an implementation of that yet, so nowhere for it to go. Your users will lose this data if present.
- Active sessions, refresh tokens, OAuth grants/devices, and email tokens.
- Blobs that aren't on disk, or aren't readable, or over the new Tranquil's `max_blob_size`, or don't hash to whatever CID they say they do, or temp-blobs.

If you've got a big ref PDS with thousands of users, I'll have you know to plan around time it currently takes to import: roughly 1000 average users per second, users with 60k records take around 20 seconds each though.

## Go time

1. Stop your ref PDS server if it isn't already, then copy the data directory and `.env` file to whichever separate place on disk your Tranquil PDS is gonna be located. This is so that we can freely just nuke this copied dir if we end up making an aborted half-done import, then we can copy from scratch.
2. Let's try a dry-run:

```
tranquil-pds --config /path/to/config.toml import-reference \
    --ref-dir /path/to/copied/reference/data \
    --ref-env /path/to/copied/reference/.env \
    --admin did:plc:youradminaccount \
    --dry-run
```

  We must act on any errors that are produced at this step.

Explanation of the options:

- `--config`: the path to the (future? incoming?) Tranquil config file, which may be omitted if `TRANQUIL_PDS_CONFIG` is set or a config exists at default location of `/etc/tranquil-pds/config.toml`. Fyi that env vars take precedence over files.
- `--ref-dir`: the reference PDS data directory, which you've copied, that has for example `account.sqlite` and `actors/`.
- `--ref-env`: the reference PDS `.env`, which you've copied.
- `--admin`: the DID of they who will become admin *on this PDS*.
- `--dry-run`: to read and check everything without writing.
- `--ref-blob-dir`: the source directory of blob files. If unspecified, we'll look in `<ref-dir>/blobs`.
- `--error-on-blob-issues`: to not just skip bad blobs with warnings but to halt on them.

On the reference PDS, there's only one single rotation key, compared to Tranquil that has them per account for security. For now, let's take the reference's single rotation key private half and put it into Tranquil even though over time as PLC ops start happening, peoples' accounts' security will upgrade to per-account-keys. `PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX` from the copied environment file shall go into `plc_legacy_rotation_key` (/ `PLC_LEGACY_ROTATION_KEY`) in your Tranquil config!

3. If no errors remain, then run the thing, but minus the `--dry-run`!

```
tranquil-pds --config /path/to/config.toml import-reference \
    --ref-dir /path/to/copied/reference/data \
    --ref-env /path/to/copied/reference/.env \
    --admin did:plc:youradminaccount
```

4. Start Tranquil PDS, using the newly created data, as per regular installation instructions!

## *"Oops, import crashed!"*

So I've tried to make the importer fail at any sign of danger like a scared horse. I think it's better for everyone, that for whatever failure reason, we don't want a half-good-half-bad imported PDS, that it should basically explode if there are any serious problems. I have tried to balance that mentality with like, genuinely (in MY opinion) skippable problems like missing/broken blobs since those aren't super important. I hope the balance is to our liking and that we won't wake up one day 5 months post-import with an otherwise good PDS and go "wait, my user 5234 is missing one single bsky post from 2023. what gives?"

> ...If skipped blobs aren't *genuinely* skippable to you, pass in `--error-on-blob-issues`.

Anyway, if an import fails halfway through, be *sure* to delete the abortion of the would-be-tranquil directory there in order to try again after fixing whatever the issue was. Using the default config, the directory in question to nuke is `/var/lib/tranquil-pds` (blobs under `/var/lib/tranquil-pds/blobs` and if using embedded DB the files are under `/var/lib/tranquil-pds/store`). If using postgres, you also have to drop and recreate the database too please!

Good luck!
