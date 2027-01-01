## ADDED Requirements

### Requirement: A request body is read to at most the largest WAF limit plus one byte
Before the plugin calls `next` or answers a request, it SHALL have read at most `L + 1` bytes of the client body, where `L` is the largest effective body limit among the WAF legs that run for that request. The bound SHALL hold whatever the `Content-Length`, transfer encoding, or HTTP version. A leg that finds a prefix an earlier leg buffered SHALL read that prefix first. A body longer than `L` SHALL be read whole only when the operator sets a limit at least as large as that body.

#### Scenario: Omitted AppSec limit bounds a 2 GiB body
- **WHEN** a router runs AppSec with `appsecBodyLimit` omitted
- **AND** a 2 GiB POST arrives with `Content-Length`, as HTTP/1.1 chunked, or as HTTP/2 without `Content-Length`
- **THEN** at most 10485761 bytes of the body have been read when `next` is called
- **AND** the request reaches `next`

#### Scenario: Zero or negative AppSec limit bounds the read like the default
- **WHEN** a router runs AppSec with `appsecBodyLimit` set to `0` or `-1`
- **AND** a 2 GiB POST arrives
- **THEN** at most 10485761 bytes of the body have been read when `next` is called

#### Scenario: Omitted ModSec limit rejects a 2 GiB body after the limit
- **WHEN** a router runs ModSec with `modsecBodyLimit` omitted
- **AND** a 2 GiB POST arrives with or without `Content-Length`
- **THEN** the plugin answers HTTP 413
- **AND** at most 8388609 bytes of the body have been read
- **AND** `next` is not called

#### Scenario: Both legs read to the larger limit plus one byte
- **WHEN** a router runs AppSec and ModSec with both body limits omitted
- **AND** a 2 GiB HTTP/2 POST without `Content-Length` arrives
- **THEN** the plugin answers HTTP 413
- **AND** at most 10485761 bytes of the body have been read
- **AND** with `appsecBodyLimit: 1048576` instead, at most 8388609 bytes have been read

#### Scenario: An explicit larger limit reads the body whole
- **WHEN** a router runs AppSec with `appsecBodyLimit: 67108864`
- **AND** a 33554432-byte POST arrives
- **THEN** the whole body has been read when `next` is called
