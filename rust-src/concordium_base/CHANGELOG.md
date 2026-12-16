## Unreleased

- CBOR decoding can independently reject indefinite-length strings, byte strings, arrays and maps, or bignum
  tags. Default decoding still accepts both forms. **Breaking:** `SerializationOptions` fields are now
  private. Use `SerializationOptions::default()` and its builder methods instead of struct literals, and
  `unknown_map_keys_policy()` instead of reading the `unknown_map_keys` field.

- Concordium DIDs can identify the network by the prefix of its genesis block hash, e.g.
  `did:ccd:4221332d34e1694168c2a0c0b3fd0f27:idp:0`, matching the reference part of `ccd:<prefix>` chain IDs.
  This works for any chain, including ones without a well-known name.
  - Added `web3id::did::GenesisHashPrefix` (with `TESTNET`/`MAINNET` constants and `from_genesis_hash`) and the
    `web3id::did::Network::Genesis` variant, plus `Network::genesis_hash_prefix` and `Network::same_chain`.
  - `Network` is now `#[non_exhaustive]`. Code outside this crate that matches on `Network` variant by variant
    (`Testnet`/`Mainnet`) must add a wildcard arm (`_ => …`) to compile. Code that only passes `Network` values
    around or compares them is unaffected.
  - Equality, ordering and hashing of `Network` compare the chain it refers to, so
    `Network::Testnet == Network::Genesis(GenesisHashPrefix::TESTNET)`, and network checks during verification
    accept either form for the same chain. For `Testnet` and `Mainnet` on their own this behaves exactly as
    before.
  - Existing serializations are unchanged: `testnet`/`mainnet` keep their string, JSON and binary
    (tags `0`/`1`) forms. The genesis form is serialized as its 32 lowercase hex characters, or as tag `2`
    followed by the 16 prefix bytes.
  - The DID parser now rejects a malformed genesis prefix (for example the wrong length or uppercase hex)
    instead of treating it as a missing network.

## 11.0.0 (2026-10-09)

- Added `transactions::cost::plt_lock_create` and `plt_lock_cancel` and constants to get the cost of send, fund, and release operations.
- Added `UpdatePayload::MaxLockDuration`, `UpdateType::UpdateMaxLockDuration`, and P11 token-parameters authorization wire support.
- BREAKING: `Payload::TokenUpdate::payload` now has type `TokenUpdatePayload` instead of `TokenOperationsPayload`.
  Wrap existing single-token payloads in `TokenUpdatePayload::Scoped`. Scoped wire encoding is unchanged and remains valid from protocol version 9 onward;
  the unscoped format uses an empty transaction-level token ID and requires protocol version 11.
- BREAKING: Scoped operation builders moved from `protocol_level_tokens::operations` to `protocol_level_tokens::token_operations`;
  the `operations` builder module now constructs "unscoped" operations, which means the token related operations now carry a token ID.
- Removed `Buffer::start`, `Buffer::start_hint` and `Buffer::result` from the trait `concordium_base::common::Buffer`. 
- Added `protocol_level_locks` module with types for PLT locks:
  - `LockId`
  - `LockCreateConfig` for creation.
  - `LockAccountFunds`
  - `LockedTokenAmount`
  Creation `memo` is removed; metadata remains opaque. Empty holder, token, and role-capability lists decode so the node can reject them after charging creation energy.
- Added CBOR serialization for `TransactionTime` and `TokenId`.
- Dynamic CBOR `Value` decoding and skipped-item traversal now default to a maximum nesting depth of 128;
  the finite limit is configurable through `SerializationOptions`, and exceeding it returns an error.

- Introduce `TokenAuthorizations` representing the CBOR encoding of the `getTokenAuthorizations` query.
- Introduce lock query boundary types representing the CBOR encoding of the `getLockInfo` query.
- Extend `TokenModuleAccountState` with the P11 lock-aware CBOR fields `locks` and `available`, including empty-lock omission semantics.
- Implemented definition for `UpdateMetadata` token operation and token event which allows to update the metadata of a protocol level token.
- Implemented definition for `TokenAdminRole` which describes the list of supported roles.
  Implemented `assignAdminRoles` and `revokeAdminRoles` token operations for RBAC too.

- Implemented `common::from_bytes_complete` that fails if all bytes are not consumed during deserialization.
- `cbor::cbor_encode` is now infallible and returns `Vec<u8>` instead of `CborSerializationResult<Vec<u8>>`
- `&[T]` no longer implements `CborSerialize` in order to avoid ambiguity with `CborSerialize` implementation for `[u8]`.
  To serialize a slice as a CBOR array, wrap it in `ArraySlice`.
  `[u8]` still implements `CborSerialize` and serializes as a CBOR bytestring.
- Removed the module `upward`. This will be added to Rust SDK crate instead.

- Changes to `protocol_level_tokens` module:
  - Removed the usage of `Upward` in `TokenOperations` type. To CBOR decode and allow unknown variants,
    the new function `TokenOperationsPayload::decode_operations_maybe_known` can be used instead.
  - Removed the types `TokenModuleRejectReason`, `TokenEvent`, `TokenEventDetails`, `TokenModuleEvent`. These types 
    will be moved to the Rust SDK crate. (`TokenModuleRejectReason` under the name `EncodedTokenModuleRejectReason`
    and `TokenModuleEvent` under the name `EncodedTokenModuleEvent`).
  - Renamed the existing type `TokenModuleEventType` that contains full token module events to `TokenModuleEvent` and
    created a new `TokenModuleEventType` that is only the type of event. The new methods
    `TokenModuleEvent::encode_event` and `TokenModuleEvent::decode_event` allows CBOR encoding from and CBOR decoding
    to `TokenModuleEvent`. The new methods `TokenModuleEventType::to_type_discriminator` and
    `TokenModuleEventType::try_from_type_discriminator` allows converting between `TokenModuleEventType`
    and `TokenModuleCborTypeDiscriminator`.
  - Renamed the existing type `TokenModuleRejectReasonType` that contains full token module reject reasons to `TokenModuleRejectReason` and
    created a new `TokenModuleRejectReasonType` that is only the type of reject reason. The new methods
    `TokenModuleRejectReason::encode_reject_reason` and `TokenModuleRejectReason::decode_reject_reason` allows CBOR encoding from and CBOR decoding
    to `TokenModuleRejectReason`. The new methods `TokenModuleRejectReasonType::to_type_discriminator` and
    `TokenModuleRejectReasonType::try_from_type_discriminator` allows converting between `TokenModuleRejectReasonType`
    and `TokenModuleCborTypeDiscriminator`.
  - Implemented `concordium_base::common::Serialize` for `TokenModuleCborTypeDiscriminator`.
  - Implemented checks in `serde::Deserialize` implementation on `TokenId` and `TokenModuleCborTypeDiscriminator` that the internal type
    invariants are fulfilled.
  - Implemented limit on pre-allocation in `concordium_base::common::Deserial` implementation on `RawCbor`.
  - The field `additional` containing dynamic CBOR model has been removed from `TokenModuleState`, `TokenModuleAccountState` and `TokenModuleInitializationParameters`.
    The field could not contain any data.

- Introduce protocol version 11 variant `ProtocolVersion::P11`.
- Set minimum supported Rust version to 1.85.
- The flag `serde_deprecated` now guards `serde::Serialize` and `serde::Deserialize` implementations on the following types. The implementations will eventually be removed.
  - `protocol_level_tokens::token_metadata_url::MetadataUrl`
  - `protocol_level_tokens::token_amount::TokenAmount`
  - `protocol_level_tokens::token_amount::TokenAmountJson`
  - `protocol_level_tokens::token_reject_reason::TokenModuleRejectReason`
  - `protocol_level_tokens::token_reject_reason::TokenModuleRejectReasonType`
  - `protocol_level_tokens::token_reject_reason::AddressNotFoundRejectReason`
  - `protocol_level_tokens::token_reject_reason::TokenBalanceInsufficientRejectReason`
  - `protocol_level_tokens::token_reject_reason::DeserializationFailureRejectReason`
  - `protocol_level_tokens::token_reject_reason::UnsupportedOperationRejectReason`
  - `protocol_level_tokens::token_reject_reason::OperationNotPermittedRejectReason`
  - `protocol_level_tokens::token_reject_reason::MintWouldOverflowRejectReason`
  - `protocol_level_tokens::token_operations::TokenOperationsPayload`
  - `protocol_level_tokens::token_operations::TokenSupplyUpdateDetails`
  - `protocol_level_tokens::token_operations::TokenPauseDetails`
  - `protocol_level_tokens::token_operations::TokenListUpdateDetails`
  - `protocol_level_tokens::token_operations::TokenTransfer`
  - `protocol_level_tokens::token_operations::CborMemo`
  - `protocol_level_tokens::token_event::TokenEvent`
  - `protocol_level_tokens::token_event::TokenEventDetails`
  - `protocol_level_tokens::token_event::TokenModuleEvent`
  - `protocol_level_tokens::token_event::TokenModuleEventType`
  - `protocol_level_tokens::token_event::TokenListUpdateEventDetails`
  - `protocol_level_tokens::token_event::TokenPauseEventDetails`
  - `protocol_level_tokens::token_event::TokenHolder`
  - `protocol_level_tokens::token_event::TokenTransferEvent`
  - `protocol_level_tokens::token_event::TokenSupplyUpdateEvent`
  - `protocol_level_tokens::token_holder::CborHolderAccount`
  - `common::types::TransactionHeaderV1`
  - `common::types::TransactionSignaturesV1`
  - `common::types::TransactionSignature`
  - `smart_contracts::WasmModule`
  - `smart_contracts::InstanceUpdatedEvent`
  - `transactions::AccountTransactionV1`
  - `transactions::construct::PreAccountTransactionV1`
  - `transactions::AccountTransaction`
  - `transactions::TransactionHeader`
  - `transactions::BakerKeysPayload`
  - `transactions::AddBakerPayload`
  - `transactions::InitContractPayload`
  - `transactions::UpdateContractPayload`
  - `transactions::ConfigureBakerPayload`
  - `transactions::ConfigureDelegationPayload`
  - `transactions::Payload`
  - `transactions::PreAccountTransaction`
  - `base::DelegationTarget`
  - `base::CommissionRates`
  - `base::CommissionRanges`
  - `base::InclusiveRange`
  - `base::MintDistributionV0`
  - `base::MintDistributionV1`
  - `update::ProtocolUpdate`
  - `update::TransactionFeeDistribution`
  - `update::GASRewards`
  - `update::GASRewardsV1`
  - `update::RootUpdate`
  - `update::Level1Update`
  - `update::HigherLevelAccessStructure`
  - `update::AccessStructure`
  - `update::AuthorizationsV0`
  - `update::AuthorizationsV1`
  - `update::BakerParameters`
  - `update::CooldownParameters`
  - `update::TimeoutParameters`
  - `update::RewardPeriodLength`
  - `update::TimeParameters`
  - `update::PoolParameters`
  - `update::FinalizationCommitteeParameters`
  - `update::ValidatorScoreParameters`
  - `update::UpdatePayload`
  - `update::CreatePlt`
  - `encrypted_transfers::types::IndexedEncryptedAmount`
  - `encrypted_transfers::types::EncryptedAmountTransferData`
  - `encrypted_transfers::types::SecToPubAmountTransferData`
  - `encrypted_transfers::types::AggregatedDecryptedAmount`
- Memory pre allocation is capped to `MAX_PRE_ALLOCATED_SIZE=4096` when cbor decoding vectors and maps.
- In V1 identity based verifiable presentations, it has been changed such that the same attribute 
  can be used both in set membership and range proofs, and at the same time being revealed. It was already possible
  for account credentials.
- The first component of a `ps_sig::Signature` can no longer be the identity of `G1`. Such a signature satisfies
  the verification equation for any message, and makes the proofs of knowledge of a signature satisfiable
  without knowing a signature. Consequently:
  - The components of `ps_sig::Signature` are no longer public. Implemented `Signature::try_new` to construct
    a signature, and `Signature::a` and `Signature::b` to access its components.
  - Deserialization of `ps_sig::Signature`, and thereby of `ps_sig::BlindedSignature`, now fails if the first
    component is the identity of `G1`. The serialization format is unchanged.
- Fixes a bug where `verify_cdi` accepts credentials with an empty AR map.

- Serialization derive macros `common::Serial` and consequently `common::Serialize` now panic when trying to serialize
  containers with a size exceeding their max bound.

## 10.0.0 (2026-01-09)

- Introduce protocol version 10 variant `ProtocolVersion::P10`.
- Changed value inside `Threshold` to be non-public since it has a non-zero constraint. Implemented `Threshold::try_new` and `Threshold::threshold`
  to allow constructing and accessing values.
- Introduced `AccountTransactionV1` and related types to support sponsored transactions.

## 9.1.0 (2026-01-07)

- Implemented Concordium verifiable presentations V1 in `web3id::v1` that includes account based and identity based credentials.
  It is an updated version of the protocol implemented in `web3id` ("V0"). 
  The primary types in the module `web3id::v1` are `PresentationV1` and `RequestV1` and the entrypoints to prove and verify are
  `RequestV1::prove` and `PresentationV1::verify`.
- Implemented anchor model for verifiable presentations V1 in `web3id::v1::anchor`.
  The primary types in the module are `VerificationRequest`, `VerificationRequestData`, `VerificationRequestAnchor`,
  `VerificationAuditRecord`, and `VerificationAuditRecord` and the entrypoint to verify a presentation
  together with a request anchor is `verify_presentation_with_request_anchor`.
- Serialization derive macros `common::Serial`, `common::Deserial` and `common::Serialize` now supports
  deriving serialization on enums. 
- Introduced the trait `TranscriptProtocol` to add and extract messages from the transcript in proof systems
  where it replaces the direct dependency on `RandomOracle` which is the "legacy" transcript implementation.
  The new implementation is `TranscriptV1` which among other things improves length prefixing of messages. 
  `TranscriptV1` is used in Concordium verifiable presentations V1.

## 9.0.0 (2025-10-29)

- Changed `Debug` implementation of secret keys and cleartext values to not print the key or value.
- Removed `ChainParameterVersionX` types and the `MintDistributionFamily`, `GASRewardsFamily` and `AuthorizationsFamily` traits and their implementations.
- Revised `UpdateSigner` implementations not to use references, since the one method (`sign_update_hash`) already takes a reference (`&self`).
- Made `find_authorized_keys` public for easier re-use.
- Changed value inside `AttributeKind` to be non-public since it has a length constraint. Implemented `AttributeKind::try_new`, `AsRef<str> for AttributeKind` and `From<AttributeKind> for String`
  to allow constructing and accessing values.
- Added `Eq` and `PartialEq` instances for
  - `UpdateKeysThreshold`
  - `InclusiveRange<T>`
  - `LeverageFactor`
  - `MintRate`
  - `CapitalBound`
  - `Ratio`
  - `HigherLevelAccessStructure<Kind>`
  - `AccessStructure`

## 8.0.0-alpha.3 (2025-10-08)

- Add support for additional fields in `TokenModuleInitializationParameters`
- Make `name`, `metadata` and `governanceAccount` optional in `TokenModuleInitializationParameters` and `TokenModuleState`
- Support decoding unsigned and negative CBOR bignums to fixed-size machine integers (`i8`, ..., `i64`, `u8`, ..., `u64`)
- Introduce `Encoded<A>` a wrapper for byte encoded types using Concordium custom binary serialization format (`Serial`/`Deserial`).
- BREAKING: Field `payload` in `UpdateInstruction` is now `Encoded<UpdatePayload>` meaning the payload stays encoded and require and additional step to decode, ensuring `UpdateInstruction` can be constructed even for future unknown `UpdatePayload` variants.
- Added a newly defined type `WasmVersionInt` to make the Wasm Version (Smart contract version) forwards compatible by storing it there as a u8.
- Remove `CborTokenHolder` wrapper.
- Support decoding indefinite length CBOR byte and text strings
- Move `BakerPoolInfo` definition to concoridum-rust-sdk

## 8.0.0 (2025-08-18)

Adds support for integrating with Concordium nodes running protocol version 9.

- Introduce protocol version 9 variant `ProtocolVersion::P9`.
- Introduce basic types related to protocol level tokens (PLT)
  - `RawCbor`: Represents CBOR encoded details for PLT module state, events, and operations
  - `CborMemo`: Represents CBOR encoded memos for PLT transactions
  - `TokenId`: A unique text identifier of a PLT
  - `TokenAmount`: A representation of a PLT amount
  - `TokenModuleRef`: The module reference of a PLT instance
  - `MetadataUrl`: An object containing the url for token metadata
  - `TokenModuleAccountState`: The state of an account with respect to a PLT token (e.g. balances or if account is on the allow/deny list)
  - `TokenModuleInitializationParameters`: The parameters that are parsed to the token module when creating a PLT token.
  - `TokenModuleState`: The state stored by the token module.
  - `TokenHolder`: A representation of the different token holder entities. Currently, only accounts are supported.
- Added new struct `CreatePlt` and corresponding `UpdatePayload` type representing the payload of a create PLT chain-update transaction creating a new token.
- Added new variant `TokenUpdate` to the `Payload` enum and corresponding `TransactionType` representing the payload of an account transaction updating a token.
- Added `TokenOperations` type to represent the different actions when updating a token (e.g. `mint/burn/transfer/pause/unpause/addAndRemoveFromToAllowDenyLists`). Operations can be created using functions in `concordium_base::protocol_level_tokens::operations`.
- Added `TokenEvent` type.
- Added `TokenEventDetails` enum with variants `Module(TokenModuleEvent)`, `Transfer(TokenTransferEvent)`, `Mint(TokenSupplyUpdateEvent)`, and `Burn(TokenSupplyUpdateEvent)`.
- Added `TokenModuleRejectReason` struct representing PLT transaction rejections.
- Added generic support for `cbor` encoding/decoding in the `cbor` module. The `cbor::cbor_decode/encode` function can encode/decode PLT types that are represented as `cbor`.
- Added `Level2KeysUpdateV2(AuthorizationsV1)` variant to the `RootUpdate` enum which must have a field `Some(create_plt)` for exposing and updating the access structure for PLT creation.
- Added new method `get_canonical_address` on the `AccountAddress` type.
- Added Clone derive for `AccountCredentialWithoutProofs`.
- Additional changes with respect to the last `alpha` release: 
  - Added PLT `TokenModuleInitializationParameters` CBOR type.
  - Support empty structs with `CborSerialize` derive macro.
  - Support CBOR decoding maps and arrays of indefinite length.
  - Fix bug where CBOR decoding would fail on empty text strings.

## 8.0.0-alpha.2 (2025-07-14)

- Adjusted cost of PLT mint/burn from 100 to 50
- Adds `pause` function to `concordium_base::protocol_level_tokens::operations`, to support pausing/unpausing
  execution of token operations.
- Adds support for decoding `paused` state as part of the state of a token module instance.
- Adds support for decoding token modules events related to pausing/unpausing tokens.

## 8.0.0-alpha.1 (2025-06-30)

- `TokenAmount` changed to require explicit number of decimals equal to the token when creating a value
- `MetadataUrl` and `TokenModuleState` now supports decoding "additional" data matching the CDDL rule `* text => any`.
- CBOR map encoding is now deterministic and follows the order described at <https://www.rfc-editor.org/rfc/rfc8949.html#name-core-deterministic-encoding>
- `TokenAmount` CBOR encoding now supports `value` in full `u64` range and not just overlap between `u64` and `i64`
- Added `TokenModuleAccountState` type.
- Removed `try_from_cbor` and `to_cbor` from a number of types implementing CBOR serialization in favour of just
  using `cbor::cbor_encode/decode`.
- The serialization of `AuthorizationsV1` is fixed to be compatible with the Haskell implementation.
- Replace concepts `TokenHolder` and `TokenGovernance` by `TokenUpdate`.
- Add `governance_account` to `TokenModuleState`.

## 8.0.0-alpha (2025-06-06)

- Protocol level token events and reject reasons are now defined in `concordium_base::protocol_level_tokens`.
  Event and reject reasons CBOR can be decoded with `TokenModuleEvent::decode_token_module_event_type` or
  `TokenModuleRejectReason::decode_reject_reason_type`.
- Transaction `Payload` now supports `TokenGovernance` payloads.
  Operations can be created using functions in `concordium_base::protocol_level_tokens::operations`
  and composed to transactions with `send::token_governance_operations` and `construct::token_governance_operations`.
- Transaction `Payload` now supports `TokenHolder` payloads.
  Operations can be created using functions in `concordium_base::protocol_level_tokens::operations`
  and composed to transactions with `send::token_holder_operations` and `construct::token_holder_operations`.
  The underlying model for protocol level tokens is defined in `concordium_base::protocol_level_tokens`.
- Publish `get_canonical_address` on `AccountAddress`
- Introduce protocol version 9 `ProtocolVersion::P9`
- Introduce basic types related to protocol level tokens (PLT)
  - `RawCbor`, `TokenId`, `TokenAmount`, `TokenModuleRef`.
  - Extend `UpdatePayload` with `CreatePlt` variant.

## 7.0.0 (2025-02-03)

- Add getter function `reward_period_epochs` to access the field in the struct `RewardPeriodLength`.
- Add constructor `TokenAddress::new` for CIS2 type `TokenAddress`.
- Introduce new chain parameters `ValidatorScoreParameters` that contain the
  threshold of maximal missed rounds before a validator gets suspended.
- Add `Default` instance for `UpdateSequenceNumber`.
- Add `FinalizationCommitteeHash` type.

## 6.0.0 (2024-08-26)

- Extend `id::types::ATTRIBUTE_NAMES` with new company attribute tags: "legalName", "legalCountry", "businessNumber" and "registationAuth".
- Add a new module `cis3_types` that defines the interface types for CIS3
  compatible contracts.
- Fix discrepancy in (de)serializing `Web3IdAttribute::Timestamp`s due to an unexpected breaking change introduced in version 0.4.32 of `chrono`.
- `concordium_base::ed25519` now also exports `SigningKey` to enable constructing `KeyPair` structs.
- Deprecated various functions related to encrypted transfers, as encrypted transfers are no longer supported in protocol version 7.

## 5.0.0 (2024-03-25)

- Set minimum supported Rust version to 1.73.
- Make fields of CIS4 events public.
- Remove the `From<SlotDuration>` and `From<DurationSeconds>` implementations
  for `chrono::Duration` and replace them with fallible `TryFrom`
  implementations that fail when durations overflow.
- `ContractAddress::new`
- `ContractName`, `ReceiveName`, `EntrypointName`, and `Parameter`
  `new_unchecked` constructors are made `const` so they can be used when
  defining constants. Similarly `Parameter::empty` is `const` now.

## 4.0.0 (2024-01-22)

- Add `MultiExp` trait that allows to have different `multiexp` algorithm implementations for different curves.
- Improve performance of the generic `multiexp` algorithm.
- Add an instance of `MultiExp` that is specific to `curve25519`.
- Add traits `Field` and `PrimeField` with implementations for the underlying field of the `BLS12-381` curve.
- Add integration with the `arkworks` library interfaces for fields and elliptic curves (wrapper types and blanket trait implementations).
- Add the `BLS12-381`implementation from the `arkworks` ecosystem.
- The public types `id::constants::ArCurve`, `id::constants::IpPairing` are defined in terms of the `arkworks` BLS12-381 implementation.
- Add a type alias `id::constants::BlsG2` for the `G2` group of `arkworks` BLS12-381.
- Upgrade `ed25519-dalek` to `v2.0`.
- Bump the `rand` version to `v0.8`
- Add implementations of `Field`, `PrimeField` and `Curve` for the Ristretto representation of `curve25519`.
- Remove `Curve::bytes_to_curve_unchecked()`.
- Rename `Cipher::from_bytes_unchecked()` to `Cipher::from_bytes()`; the method uses `deserial()` instead of `Curve::bytes_to_curve_unchecked()`.
- Support `P7` protocol version.
- The `Debug` implementation for `ContractEvent` displays the value in `hex`.
  The alternate formatter (using `#`) displays it as a list of bytes.
- Add `FromStr` and `Display` instances to `dodis_yampolskiy_prf::SecretKey`.
- Change `Debug` instance of `dodis_yampolskiy_prf::SecretKey` to hide the value.
- Remove `Timestamp` to instead reexport the similar type from `concordium_contracts_common`.
  This adds several new methods, but results in a breaking change in the `serde::Serialize` implementation, which is now using string containing RFC3393 representation instead the underlying milliseconds.
- Remove `smart_contracts::WasmVersion` to instead reexport a similar type from `concordium_contracts_common`.
  This adds a `FromStr` implementation and changes the associated type `TryFrom<u8>::Error` from `anyhow::Error` to `concordium_contracts_common::U8WasmVersionConvertError`.

## 3.2.0 (2023-11-22)

- Add `From` trait to convert `AccountKeys` into `AccountPublicKeys`.
- Add `singleton` and `new` function to `AccountAccessStructure`.
- Export `PublicKey`, `SecretKey`, and `Signature` type from `ed25519_dalek` crate.
- Add `sign_message` function to sign a message with all `AccountKeys`. The return type is `AccountSignatures`.
- Support using `validatorId` instead of `bakerId` when parsing
  `BakerCredentials` from JSON.

## 3.1.1 (2023-10-27)

- Add helpers `from_file` and `from_slice` to construct a `WasmModule`.

## 3.1.0 (2023-10-18)

- Fix `Display` implementation of `Web3IdAttribute::Timestamp` attribute.
- Add helper method `parse` to `ContractEvent` for deserializing into types that implement `concordium_contracts_common::Deserial`.

## 3.0.1 (2023-08-28)

- Add `Serialize` and `Deserialize` instances to `CredentialStatus` type.
- Fix the epoch when converting Web3ID attributes from Unix epoch to `-262144-01-01T00:00:00Z`.
  The representable timestamps are between `-262144-01-01T00:00:00Z` and
  `+262143-12-31T23:59:59.999Z`


## 3.0.0 (2023-08-21)

- Remove the constant `MAX_ALLOWED_INVOKE_ENERGY` since it was no longer
  relevant with the way the node currently handles the invoke API.
- Add `ED25519_SIGNATURE_LENGTH` constant for the size of an ed25519 signature.
- Add `concordium_contracts_common::{Serial,Deserial}` implementations to
  `CredentialPublicKeys` and `AccountAccessStructure`.
- Add `sign_data` and `generate` methods to `AccountKeys` to sign arbitrary
  data, and to generate a fresh set of keys.
- Add `From<&AccountKeys>` instance for AccountAccessStructure.
- Add `verify_data_signature` function to verify a signature with account keys
  on arbitrary data.
- Update notation of sigma protocols to better match the literature and the bluepaper.
- Move all sigma protocols to a common sigma-protocol crate.
- Move all range proof helper functions to `range_proofs`.
- Add a new module `web3id` that defines types related to Web3ID and implements
  proving and verification functions.
- Add a new module `cis4_types` that defines the interface types for CIS4
  compatible contracts.

## 2.0.0 (2023-06-16)

- Extend types `UpdatePayload` and `UpdateType` with variants introduced in protocol version 6.
- Implement `Serial` and `Deserial` for `num::rational::Ratio<u64>` and `Duration`.
- Introduce types for protocol version 6: `Ratio`, `ChainParameterVersion2`, `GASRewardsCPV1`, `TimeoutParameters` and `FinalizationCommitteeParameters`.

## 1.2.0 (2023-05-08)

- Add helpers to extract policy from credentials.
- Add helpers to `TransactionTime` to construct future timestamps relative to
  current time, and from a unix timestamp.
- Add `new_` helpers to `cis2::TokenId` to simplify the common case of token id
  construction from integral types.
- Add new sigma protocol `VecComEq` for linking a vector commitment with individual commitments.
- Add `VecCommitmentKey` for generating vector commitments.
- Fix a serialization bug for UpdatePayload. The serialization did not match
  that of the node for AddIdentityProvider and AddAnonymityRevoker payloads.

## 1.1.1 (2023-04-13)

- Add Serialize instances to `Proof` and `Statement` types, and its constituent
  parts (`AtomicProof` and `AtomicStatement`).
- `Deserial` for `BTreeMap` and `BTreeSet` no longer requires `Copy`.

## 1.1.0 (2023-04-12)

- Additions to `Energy` type:
  - Add helper methods to `Energy`: `checked_sub` and `tick_energy`.
  - Derive `Sub`.
- Add `InsufficientEnergy` type.
- Derive `PartialEq`/`Eq` to `ContractTraceElement`, `InstanceUpdatedEvent`, and `ContractEvent`.
- Add `size` (in bytes) methods to `InitContractPayload` and `UpdateContractPayload` types.

## 1.0.0

- Initial public release.
