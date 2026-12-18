# zca-rl Architecture & Porting Specification

## 1. Reference Baselines
- `zca-js` v2.4.0 (`RFS-ADRENO/zca-js`): canonical Zalo Web (default `zpw_ver=695`, `zpw_type=30`; live `apiVersion`/`apiType` detected from chat.zalo.me) protocol semantics.
- `zca-rs` v0.1.0: strict typed error taxonomy, cookie merge, WSS binary frame parser, and retry/close-reason state machine.

## 2. Module Graph (100% Pure Rul v1.2, Compact `.rul`)
1. `src/zca_crypto.rul` (`cap FFI|DIVERGE`):
   - OpenSSL `libcrypto.so.3` EVP bindings: `EVP_md5`, `EVP_aes_128_cbc`, `EVP_aes_256_cbc`, `EVP_aes_128_gcm`, `EVP_aes_256_gcm` (with 16-byte IV & AAD control).
   - `libz.so.1` inflate bindings (`inflateInit2_` with `windowBits` `-15`, `15`, `15+32`) for Zalo WebSocket compressed event payloads.
   - `get_sign_key(type, sorted_params)` -> `"zsecure" + type + sorted_values` -> lowercase hex MD5.
   - `generate_zalo_uuid(user_agent)` -> `<uuidv4>-<md5(user_agent)>`.
   - Sensitive key buffers zeroed immediately after encrypt/decrypt.
2. `src/zca_context.rul` & `src/zca_http.rul` (`cap NET|FFI|DIVERGE`):
   - Cookie jar (`Set-Cookie` parsing, domain/path matching, `Cookie` header serialization).
   - Dynamic `service_map` endpoint lookup (`chat`, `group_poll`, `friend`, `file`, `sticker`, `zpw_ws`).
   - Encrypted query/form builder (`zcid`, `zcid_ext`, `enc_ver=v2`, `params` AES-CBC base64) + response decryptor.
   - Chunked multipart media uploader (`upload_attachment`).
3. `src/zca_auth.rul` (`cap NET|FS_WRITE|FFI|DIVERGE`):
   - `login_qr`: session bootstrap -> QR generation -> long-poll status transitions (`Generated` -> `Scanned` -> `Confirmed` | `Expired` | `Declined` | `Aborted`) -> `getLoginInfo` decrypt -> `secret_key` + `uid` + `service_map`.
   - `login`: restore & verify existing `(imei, user_agent, cookies)` session.
4. `src/zca_ws.rul` (`cap NET|FFI|DIVERGE`):
   - Non-blocking WSS client over `stdlib/tls.rul` + `stdlib/ws_frame.rul`.
   - Binary frame layout `[version=1, cmd_lo, cmd_hi, sub_cmd, ...json_utf8]`, `decrypt_resp` (`encrypt_type` `0`, `1`, `2`, `3` AES-CBC/AES-GCM + base64 + `libz` inflate).
   - Heartbeat ping timer, endpoint rotation across `zpw_ws[]`, `request_old_messages` / `request_old_reactions`, and close-code mapping (`1000`, `1006`, `3000`, `3003`).
5. `src/zca_apis.rul`:
   - Messaging (`send_message`, `forward_message`, `undo`, `delete_message`, `set_reaction`, `send_seen`, `send_typing`).
   - Friendship & Profile (`find_user`, `get_user_info`, `fetch_account_info`, `get_all_friends`, `send_friend_request`, `accept_friend_request`, `reject_friend_request`, alias/block ops).
   - Groups, Stickers, Boards/Polls, Reminders & Catalogs (`get_all_groups`, `get_group_info`, `get_group_members_info`, `get_group_chat_history`, `get_list_board`, `get_poll_detail`, `get_stickers`, `get_stickers_detail`, group admin, reminders, catalogs).
6. `bin/zca_worker.rul`:
   - Standalone NDJSON stdio worker + CLI (`--stdio` / `--json`) exposing both raw `zca.*` library ops and high-level session/listener supervision.

## zca-js v2.4.0 parity (RS #434)

- **apiVersion/apiType**: `login_cookie` fetches `https://chat.zalo.me/` + the `default-embed-render.*.js` bundle (SSRF-pinned to `zalo-chat-static.*`) and reads `apiVersion` / `apiType` (`embed` => 31 else 30); falls back to 695/30. An explicit `zpwVer`/`zpwType` from the worker wins.
- **getServerInfo**: anonymous pre-session call (best-effort, `sp_mtn`/`bkt` default -1, optional `viewerKey`), then a post-`getLoginInfo` call (`floatMenuPos=null`, `sp_mtn`/`bkt` from the pre call). Settings kept in `zcactx.idx[1024..]`: `ping_interval` (WS heartbeat), `chunk_size_file` (upload chunking), `close_and_retry_codes`, `rotate_error_codes` (WS close handling).
- **loginQR**: `cliGenQR=0`, `continue=https://chat.zalo.me/` on logininfo/generate/waiting-scan/waiting-confirm, no verify-client; `data.status==4` = 2-layer scan (new code/token/image, TTL reset, poll JSON `"second_scan":true`), `status==5` = error; HTTP 502/504 behave like `error_code 8`; `data.url` is SSRF-validated before checkSession; `jr/userinfo` must report `logged`.
- **Quote**: `qmsgType` mapped per `getClientMessageType`, group quotes carry `qmsgAttach` per `prepareQMSGAttach`.
