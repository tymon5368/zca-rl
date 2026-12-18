# zca-rl

**`zca-rl`** is a 100% pure-[Rul](https://github.com/rul-lang/rul) Zalo client library (zero Rust, zero Node.js runtime required in production), ported with 1:1 cryptographic and protocol parity from [`zca-js`](https://github.com/RFS-ADRENO/zca-js) and `zca-rs`.

## Highlights

- **100% Pure Rul (`v1.2+` Compact `.rul` + Proof-Carrying `.rl` IR):**
  - Zero Rust source files; compiles directly to standalone native AOT ELF/Mach-O/PE binaries (`~249 KiB`, `< 250 KiB`) in milliseconds via `./scripts/build.sh` (`rul link -O` + `rul build -O`).
  - Explicit capability declarations (`cap NET|FS_READ|DIVERGE|FFI`) and bounded region memory (`region_decl` proofs).
- **1:1 Protocol & Cryptographic Parity with `zca-js` & `zca-rs`:**
  - `src/zca_crypto.rul`: `zsecure` sorted-parameter MD5 signing (`get_sign_key`), Zalo IMEI/UUID generator, `AES-128/256-CBC` (PKCS7), `AES-128/256-GCM` (16-byte IV & AAD), and `libz` (`deflate` / `zlib` / `gzip`) WebSocket event payload decompression.
  - `src/zca_context.rul` & `src/zca_http.rul`: Session state (`imei`, `user_agent`, Cookie Jar, `secret_key`, `zpw_ver=695` (live-detected), `zpw_type=30`, `service_map`), encrypted HTTPS GET/POST form & chunked multipart upload over Rul `stdlib/{tls,http_client,json_tape}.rul`.
  - `src/zca_auth.rul` & `src/zca_ws.rul`: Full QR Login state machine (`login_qr`), cookie session login (`login`), and real-time WSS Event Listener (`stdlib/{tls,ws_frame}.rul`) with rotatable `zpw_ws` endpoints, heartbeat pings, binary frame decoding `[1, cmd_lo, cmd_hi, sub_cmd]`, `request_old_messages` / `request_old_reactions` history sync, and close-code handling (`1000`, `1006`, `3000`, `3003`).
  - `src/zca_apis.rul`: Complete Zalo API surface:
    - **Messaging & Media:** `send_message` (text, styles, `@mentions`, reply quotes, attachments), chunked file/image upload, `forward_message`, `undo` (recall), `delete_message`, `set_reaction`, `send_seen`, `send_typing`, `get_stickers`, `get_stickers_detail`.
    - **Friendship & Profiles:** `find_user`, `get_user_info`, `fetch_account_info`, `get_all_friends`, `send_friend_request`, `accept_friend_request`, `reject_friend_request`, alias & block management.
    - **Groups, Boards, Polls, Reminders & Catalogs:** `get_all_groups`, `get_group_info`, `get_group_members_info`, `get_group_chat_history`, group administration, `get_list_board`, `get_poll_detail`, reminders, and zBusiness catalogs.
  - `bin/zca_worker.rul`: Long-lived NDJSON stdio worker & CLI for seamless integration into desktop/server hosts (such as RustSale v4).

## Building & Verifying

```bash
./scripts/build.sh --check-only
./scripts/build.sh
```
