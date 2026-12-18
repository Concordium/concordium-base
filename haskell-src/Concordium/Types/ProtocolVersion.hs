{-# LANGUAGE ConstraintKinds #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE EmptyCase #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE InstanceSigs #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE StandaloneKindSignatures #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE UndecidableInstances #-}
-- We suppress redundant constraint warnings since GHC does not detect when a constraint is used
-- for pattern matching. (See: https://gitlab.haskell.org/ghc/ghc/-/issues/20896)
{-# OPTIONS_GHC -Wno-redundant-constraints #-}

-- The class 'IsProtocolVersion' identifies the singleton for each 'ProtocolVersion',
-- and should have an instance for each constructor of 'ProtocolVersion'.
-- In other words the constraint 'IsProtocolVersion' contextualizes the function
-- with the protocol version.

-- | This module contains the 'ProtocolVersion' datatype, which enumerates the
--  (supported) versions of the protocol for the consensus layer and up.
--  For the most part, 'ProtocolVersion' should be used at the kind level, and
--  its constructors promoted to types (as @'P1@).
--
--  In addition to 'ProtocolVersion' we define the GADT 'SProtocolVersion',
--  which is indexed by the protocol version.
--  i.e. @SProtocolVersion :: ProtocolVersion -> Type@. For each protocol version @pv@,
--  there is a singleton constructor of type @SProtocolVersion pv@, which is named
--  by prepending "S" to the protocol version constructor (e.g. @SP1 :: SProtocolVersion 'P1@).
--  This is generated from the definition of 'ProtocolVersion' by the singletons library, along
--  with a number of useful typeclass instances.
module Concordium.Types.ProtocolVersion (
    -- * Protocol version

    -- | An enumeration of the supported versions of the consensus protocol.
    --  Binary and JSON serializations are as 'Word64' corresponding to the protocol number.
    ProtocolVersion (..),
    -- | The singleton type associated with 'ProtocolVersion'.
    --  There is a unique constructor of 'SProtocolVersion' for
    --  each constructor of 'ProtocolVersion'.
    SProtocolVersion (..),
    IsProtocolVersion,
    protocolVersion,
    SomeProtocolVersion (..),
    promoteProtocolVersion,
    demoteProtocolVersion,
    protocolVersionToWord64,
    MonadProtocolVersion (..),

    -- * Chain parameters version

    -- | The version of the chain parameters.
    --
    --  * 'ChainParametersV0' is used in 'P1', 'P2' and 'P3'.
    --
    --  * 'ChainParametersV1' is used in 'P4' and 'P5'. This has the following changes:
    --
    --      - Mint-per-slot rate is removed from the mint distribution parameters.
    --      - New time parameters are introduced that combine payday length and mint-per-payday rate.
    --        These time parameters are updatable (introducing a new access structure).
    --      - The cooldown parameters are changed to use real time instead of number of epochs.
    --        The cooldown parameters are made updatable (introducing a new access structure).
    --
    --  * 'ChainParametersV2' is used in 'P6', which introduces the new consensus protocol.
    --    This has the following changes:
    --
    --      - Election difficulty is removed as a parameter.
    --      - New consensus parameters are introduced, consisting of three parameter groups that are
    --        separately updatable (using the same access structure as for election difficulty).
    --        These are:
    --
    --          * Timeout parameters: timeout base time, timeout increase factor, timeout decrease factor.
    --          * Minimum block time.
    --          * Block energy limit.
    --
    --      - The finalization proof reward is removed from the GAS rewards.
    --
    --  * 'ChainParametersV3' is used in 'P8' to 'P10'. It adds validator score parameters.
    --
    --  * 'ChainParametersV4' is used in 'P11'. It adds the required maximum lock duration.
    --    Query responses still use the external version-3 format.
    ChainParametersVersion (..),
    -- | Singleton type corresponding to 'ChainParametersVersion'.
    SChainParametersVersion (..),
    IsChainParametersVersion,
    chainParametersVersion,
    demoteChainParameterVersion,
    -- | The chain parameters version for a given protocol version.
    chainParametersVersionFor,
    -- | The chain parameters version for a given protocol version (at the type level).
    ChainParametersVersionFor,
    -- | The chain parameters version for a given protocol version (on singletons).
    sChainParametersVersionFor,
    -- | Defunctionalisation symbol for 'ChainParametersVersionFor'.
    ChainParametersVersionForSym0,

    -- * Authorizations version

    -- | Version of the authorizations structure.
    --
    --  * 'AuthorizationsVersion0' ('ChainParametersV0').
    --  * 'AuthorizationsVersion1' ('ChainParametersV1', 'ChainParametersV2'): add access structures
    --    for cooldown parameters and time parameters
    AuthorizationsVersion (..),
    -- | Singleton type associated with 'AuthorizationsVersion'.
    SAuthorizationsVersion (..),
    -- | The authorizations version associated with a protocol version.
    authorizationsVersionFor,
    authorizationsVersion,
    -- | The authorizations version associated with a protocol version (types).
    AuthorizationsVersionFor,
    -- | The authorizations version associated with a protocol version (singletons).
    sAuthorizationsVersionFor,
    IsAuthorizationsVersion,
    IsCompatibleAuthorizationsVersion,

    -- * Account version

    -- | A data kind used for parametrising account-related types.
    --  This is used rather than 'ProtocolVersion' to coalesce cases where different protocol versions
    --  share the same account format.
    --
    --    * 'AccountV0' is used in 'P1', 'P2' and 'P3'.
    --
    --    * 'AccountV1' is used in 'P4'. Adds stake delegation.
    --
    --    * 'AccountV2' is used in 'P5' and 'P6'. Modifies the hash calculation.
    --
    --    * 'AccountV3' is used in 'P7'. Modifies the stake cooldown behaviour.
    --
    --    * 'AccountV4' is used in 'P8'. Adds suspension of inactive validators.
    --
    --    * 'AccountV5' is used in 'P9'. Adds protocol level tokens.
    AccountVersion (..),
    -- | Singleton type corresponding to 'AccountVersion'.
    SAccountVersion (..),
    IsAccountVersion,
    accountVersion,
    -- | The account version for a given protocol version.
    accountVersionFor,
    -- | The account version for a given protocol version (at the type level).
    AccountVersionFor,
    -- | The account version for a given protocol version (on singletons).
    sAccountVersionFor,

    -- * Transaction outcomes version

    -- | Transaction outcomes versions.
    --  The difference between the two versions are only related
    --  to the hashing scheme.
    --
    --    * 'TOVO' is used in P1 to P4. The hash is computed as a simple hash list.
    --      All the contents of the transaction summaries are used for computing the hash.
    --
    --    * 'TOV1' is used in P5 and onwards. The hash is computed via a merkle tree and the
    --      exact reject reasons for failed transactions are omitted from the hash.
    --
    --    * 'TOV2' is used in P7 and onwards. The hash is computed similarly to 'TOV1',
    --      except the merkle trees are hashed to include the size.
    --
    --    * 'TOV3' is used in P10 and onwards. The hash is computed as before,
    --      but the `TransactionSummary` contains a new `SponsorDetails` field
    --      that is included in the hashing.
    TransactionOutcomesVersion (..),
    -- | Singleton type corresponding to 'TransactionOutcomesVersion'.
    STransactionOutcomesVersion (..),
    IsTransactionOutcomesVersion,
    transactionOutcomesVersion,
    -- | The transaction outcomes version for a given protocol version.
    transactionOutcomesVersionFor,
    -- | The transaction outcomes version for a given protocol version (at the type level).
    TransactionOutcomesVersionFor,
    -- | The transaction outcomes version for a given protocol version (on singletons).
    sTransactionOutcomesVersionFor,
    -- | Whether the `TransactionSummary` for the given transaction outcome
    --  version contains the sponsor details field. Present since P10.
    hasSponsorDetails,
    sHasSponsorDetails,
    HasSponsorDetails,

    -- * Delegation support

    -- | Determine whether delegation is supported for a particular account version.
    supportsDelegation,
    -- | Determine whether delegation is supported for a particular account version (at the type level).
    SupportsDelegation,
    -- | Determine whether delegation is supported for a particular account version (on singletons).
    sSupportsDelegation,
    SAVDelegationSupport (..),
    AVSupportsDelegation,
    PVSupportsDelegation,
    delegationSupport,
    protocolSupportsDelegation,

    -- * Flexible cooldown support

    -- | Determine if flexible cooldown is supported. That is, multiple cooldown times for
    -- different pieces of stake.
    supportsFlexibleCooldown,
    -- | Determine if flexible cooldown is supported. That is, multiple cooldown times for
    -- different pieces of stake (at the type level).
    SupportsFlexibleCooldown,
    -- | Determine if flexible cooldown is supported. That is, multiple cooldown times for
    -- different pieces of stake (on singletons).
    sSupportsFlexibleCooldown,
    AVSupportsFlexibleCooldown,
    PVSupportsFlexibleCooldown,

    -- * Validator suspension support

    -- | Determine whether validators can be suspended/resumed. A validator with
    --   a suspended account is in essence not participating in the consensus.
    --   Its stake and delegators stay unchanged.
    SupportsValidatorSuspension,
    supportsValidatorSuspension,
    sSupportsValidatorSuspension,
    -- | Determine whether the protocol supports suspending/resuming of validators.
    protocolSupportsSuspend,
    -- | Deterimne whether a specific account version supports suspending/
    -- resuming of validators.
    AVSupportsValidatorSuspension,
    PVSupportsValidatorSuspension,

    -- * PLT support

    -- | Determine whether protocol level tokens are supported for a given account version.
    supportsPLT,
    -- | Determine whether protocol level tokens are supported for a given account version (at the type level).
    SupportsPLT,
    -- | Determine whether protocol level tokens are supported for a given account version (on singletons).
    sSupportsPLT,
    protocolSupportsPLT,
    AVSupportsPLT,
    PVSupportsPLT,
    PVSupportsHaskellManagedPLT,
    PVSupportsRustManagedPLT,
    SupportsRustManagedECP,
    sSupportsRustManagedECP,
    PVSupportsRustManagedECP,
    -- | Version of PLT state (disregarding PLT account state which is handled separately).
    --
    -- * 'PLTStateNone': there is no PLT state (on protocol versions where 'SupportsPLT' is 'False')
    -- * 'PLTStateV0': the state is managed in Haskell.
    -- * 'PLTStateV1': the state is managed in Rust (token account state excluded)
    PLTStateVersion (..),
    -- | The singleton type associated with 'PLTStateVersion'.
    SPLTStateVersion (..),
    IsPLTStateVersion,
    pltStateVersion,
    -- | The PLT state version for a given protocol version.
    pltStateVersionFor,
    -- | The PLT state version for a given protocol version (at the type level).
    PltStateVersionFor,
    -- | The PLT state version for a given protocol version (on singletons).
    sPltStateVersionFor,
    -- | If PLT state is present for a given PLT state version.
    pltStatePresent,
    -- | If PLT state is present for a given PLT state version (at the type level).
    PltStatePresent,
    -- | If PLT state is present for a given PLT state version (on singletons).
    sPltStatePresent,

    -- * Sponsored transactions support

    -- | Determine whether sponsored transactions are supported.
    SupportsSponsoredTransactions,
    supportsSponsoredTransactions,
    sSupportsSponsoredTransactions,

    -- * Block hash version

    -- | The version of the block hashing structure.
    BlockHashVersion (..),
    -- | Singleton type corresponding to 'BlockHashVersion'.
    SBlockHashVersion (..),
    IsBlockHashVersion,
    blockHashVersion,
    -- | The block hash version for a given protocol version.
    blockHashVersionFor,
    -- | The block hash version for a given protocol version (at the type level).
    BlockHashVersionFor,
    -- | The block hash version for a given protocol version (on singletons).
    sBlockHashVersionFor,
    -- | Whether the block state hash is tracked as part of the block metadata.
    blockStateHashInMetadata,
    -- | Whether the block state hash is tracked as part of the block metadata (at the type level).
    BlockStateHashInMetadata,
    -- | Whether the block state hash is tracked as part of the block metadata (on singletons).
    sBlockStateHashInMetadata,

    -- * Feature guards
    supportsMemo,
    supportsV0ContractCreation,
    supportsV1Contracts,
    supportsUpgradableContracts,
    supportsChainQueryContracts,
    supportsAccountAliases,
    supportsDelegationPV,
    supportsSignExtensionInstructions,
    supportsGlobalsInInitSections,
    omitCustomSectionFromSize,
    supportsAccountSignatureChecks,
    supportsContractInspectionQueries,
    applyCopyMetering,
    supportsEncryptedTransfers,
    supportsUnscopedTokenUpdate,
    supportsPLTLocks,

    -- * Defunctionalisation symbols
    P1Sym0,
    P2Sym0,
    P3Sym0,
    P4Sym0,
    P5Sym0,
    P6Sym0,
    P7Sym0,
    P8Sym0,
    P9Sym0,
    P10Sym0,
    P11Sym0,
    TOV0Sym0,
    TOV1Sym0,
    TOV2Sym0,
    TOV3Sym0,
) where

import Control.Monad.Except (ExceptT)
import Control.Monad.Reader (ReaderT)
import Control.Monad.Trans.Maybe (MaybeT)
import Data.Aeson
import Data.Aeson.Types
import Data.Kind
import Data.Serialize
import Data.Singletons.Base.TH
import Data.Word

import Concordium.Utils.Serialization.Put (PutT)
import GHC.TypeError

-- See the splice documentation in 'Parameters.hs' for an explanation of what is generated.
$( singletons
    [d|
        -- \|An enumeration of the supported versions of the consensus protocol.
        -- Binary and JSON serializations are as Word64 corresponding to the protocol number.
        data ProtocolVersion
            = P1
            | P2
            | P3
            | P4
            | P5
            | P6
            | P7
            | P8
            | P9
            | P10
            | P11
            deriving (Eq, Ord)

        data ChainParametersVersion
            = ChainParametersV0
            | ChainParametersV1
            | ChainParametersV2
            | ChainParametersV3
            | ChainParametersV4
            deriving (Eq, Ord)

        chainParametersVersionFor :: ProtocolVersion -> ChainParametersVersion
        chainParametersVersionFor P1 = ChainParametersV0
        chainParametersVersionFor P2 = ChainParametersV0
        chainParametersVersionFor P3 = ChainParametersV0
        chainParametersVersionFor P4 = ChainParametersV1
        chainParametersVersionFor P5 = ChainParametersV1
        chainParametersVersionFor P6 = ChainParametersV2
        chainParametersVersionFor P7 = ChainParametersV2
        chainParametersVersionFor P8 = ChainParametersV3
        chainParametersVersionFor P9 = ChainParametersV3
        chainParametersVersionFor P10 = ChainParametersV3
        chainParametersVersionFor P11 = ChainParametersV4

        -- \* Account versions

        -- \|A data kind used for parametrising account-related types.
        -- This is used rather than 'ProtocolVersion' to coalesce cases where different protocol versions
        -- share the same account format.
        data AccountVersion
            = -- \|Account version used in P1, P2, and P3.
              AccountV0
            | -- \|Account version used in P4. Adds stake delegation.
              AccountV1
            | -- \|Account version used in P5, and P6. Modifies hashing.
              AccountV2
            | -- \|Account version used from P7. Modifies stake cooldown.
              AccountV3
            | -- \|Account version used in P8. Adds suspension of inactive validators.
              AccountV4
            | -- \|Account version used in P9. Adds protocol level tokens.
              AccountV5

        -- \|'AccountVersion' associated with a 'ProtocolVersion'.
        accountVersionFor :: ProtocolVersion -> AccountVersion
        accountVersionFor P1 = AccountV0
        accountVersionFor P2 = AccountV0
        accountVersionFor P3 = AccountV0
        accountVersionFor P4 = AccountV1
        accountVersionFor P5 = AccountV2
        accountVersionFor P6 = AccountV2
        accountVersionFor P7 = AccountV3
        accountVersionFor P8 = AccountV4
        accountVersionFor P9 = AccountV5
        accountVersionFor P10 = AccountV5
        accountVersionFor P11 = AccountV5

        -- \|Authorizations version.
        data AuthorizationsVersion
            = AuthorizationsVersion0 -- \^Initial set of authorizations
            | AuthorizationsVersion1 -- \^Adds cooldown parameters and time parameters
            | AuthorizationsVersion2 -- \^Adds authorization for the CreatePLT chain update
            | AuthorizationsVersion3 -- \^Adds authorization for token and lock related parameter updates

        -- \|The authorizations version associated with a protocol version.
        authorizationsVersionFor :: ProtocolVersion -> AuthorizationsVersion
        authorizationsVersionFor P1 = AuthorizationsVersion0
        authorizationsVersionFor P2 = AuthorizationsVersion0
        authorizationsVersionFor P3 = AuthorizationsVersion0
        authorizationsVersionFor P4 = AuthorizationsVersion1
        authorizationsVersionFor P5 = AuthorizationsVersion1
        authorizationsVersionFor P6 = AuthorizationsVersion1
        authorizationsVersionFor P7 = AuthorizationsVersion1
        authorizationsVersionFor P8 = AuthorizationsVersion1
        authorizationsVersionFor P9 = AuthorizationsVersion2
        authorizationsVersionFor P10 = AuthorizationsVersion2
        authorizationsVersionFor P11 = AuthorizationsVersion3

        -- \|Transaction outcomes versions.
        -- The difference between the two versions are only related
        -- to the hashing scheme.
        --  * 'TOVO' is used in P1 to P4. The hash is computed as a simple hash list.
        --  All the contents of the transaction summaries are used for computing the hash.
        --  * 'TOV1' is used in P5 and P6. The hash is computed via a merkle tree and the
        --  exact reject reasons for failed transactions are omitted from the hash.
        --  * 'TOV2' is used in P7 and onwards. The hash is computed similarly to 'TOV1',
        --  except the merkle trees are hashed to include the size.
        --  * 'TOV3' is used in P10 and onwards. The hash is computed as before,
        --    but the `TransactionSummary` contains a new `SponsorDetails` field
        --    that is included in the hashing.
        data TransactionOutcomesVersion
            = TOV0
            | TOV1
            | TOV2
            | TOV3

        -- \|Projection of 'ProtocolVersion' to 'TransactionOutcomesVersion'.
        transactionOutcomesVersionFor :: ProtocolVersion -> TransactionOutcomesVersion
        transactionOutcomesVersionFor P1 = TOV0
        transactionOutcomesVersionFor P2 = TOV0
        transactionOutcomesVersionFor P3 = TOV0
        transactionOutcomesVersionFor P4 = TOV0
        transactionOutcomesVersionFor P5 = TOV1
        transactionOutcomesVersionFor P6 = TOV1
        transactionOutcomesVersionFor P7 = TOV2
        transactionOutcomesVersionFor P8 = TOV2
        transactionOutcomesVersionFor P9 = TOV2
        transactionOutcomesVersionFor P10 = TOV3
        transactionOutcomesVersionFor P11 = TOV3

        -- \| Whether the `TransactionSummary` for the given transaction outcome
        --  version contains the sponsor details field. Present since P10.
        hasSponsorDetails :: TransactionOutcomesVersion -> Bool
        hasSponsorDetails TOV0 = False
        hasSponsorDetails TOV1 = False
        hasSponsorDetails TOV2 = False
        hasSponsorDetails TOV3 = True

        supportsDelegation :: AccountVersion -> Bool
        supportsDelegation AccountV0 = False
        supportsDelegation AccountV1 = True
        supportsDelegation AccountV2 = True
        supportsDelegation AccountV3 = True
        supportsDelegation AccountV4 = True
        supportsDelegation AccountV5 = True

        supportsFlexibleCooldown :: AccountVersion -> Bool
        supportsFlexibleCooldown AccountV0 = False
        supportsFlexibleCooldown AccountV1 = False
        supportsFlexibleCooldown AccountV2 = False
        supportsFlexibleCooldown AccountV3 = True
        supportsFlexibleCooldown AccountV4 = True
        supportsFlexibleCooldown AccountV5 = True

        supportsValidatorSuspension :: AccountVersion -> Bool
        supportsValidatorSuspension AccountV0 = False
        supportsValidatorSuspension AccountV1 = False
        supportsValidatorSuspension AccountV2 = False
        supportsValidatorSuspension AccountV3 = False
        supportsValidatorSuspension AccountV4 = True
        supportsValidatorSuspension AccountV5 = True

        supportsPLT :: AccountVersion -> Bool
        supportsPLT AccountV0 = False
        supportsPLT AccountV1 = False
        supportsPLT AccountV2 = False
        supportsPLT AccountV3 = False
        supportsPLT AccountV4 = False
        supportsPLT AccountV5 = True

        supportsSponsoredTransactions :: ProtocolVersion -> Bool
        supportsSponsoredTransactions P1 = False
        supportsSponsoredTransactions P2 = False
        supportsSponsoredTransactions P3 = False
        supportsSponsoredTransactions P4 = False
        supportsSponsoredTransactions P5 = False
        supportsSponsoredTransactions P6 = False
        supportsSponsoredTransactions P7 = False
        supportsSponsoredTransactions P8 = False
        supportsSponsoredTransactions P9 = False
        supportsSponsoredTransactions P10 = True
        supportsSponsoredTransactions P11 = True

        -- \| A type representing the different hashing structures used for the block hash depending on
        -- the protocol version.
        data BlockHashVersion
            = -- \| Block hashing version 0, used for P1 to P6.
              BlockHashVersion0
            | -- \| Block hashing version 1, used for P7.
              BlockHashVersion1

        -- \| Projection of 'ProtocolVersion' to 'BlockHashVersion'.
        blockHashVersionFor :: ProtocolVersion -> BlockHashVersion
        blockHashVersionFor P1 = BlockHashVersion0
        blockHashVersionFor P2 = BlockHashVersion0
        blockHashVersionFor P3 = BlockHashVersion0
        blockHashVersionFor P4 = BlockHashVersion0
        blockHashVersionFor P5 = BlockHashVersion0
        blockHashVersionFor P6 = BlockHashVersion0
        blockHashVersionFor P7 = BlockHashVersion1
        blockHashVersionFor P8 = BlockHashVersion1
        blockHashVersionFor P9 = BlockHashVersion1
        blockHashVersionFor P10 = BlockHashVersion1
        blockHashVersionFor P11 = BlockHashVersion1

        -- \| Whether the block state hash is tracked as part of the block metadata.
        blockStateHashInMetadata :: BlockHashVersion -> Bool
        blockStateHashInMetadata BlockHashVersion0 = False
        blockStateHashInMetadata BlockHashVersion1 = True

        -- \| Version of PLT state (disregarding PLT account state which is handled separately).
        --
        -- \* 'PLTStateNone': there is no PLT state (on protocol versions where 'SupportsPLT' is 'False')
        -- \* 'PLTStateV0': the state is managed in Haskell.
        -- \* 'PLTStateV1': the state is managed in Rust (token account state excluded)
        data PLTStateVersion
            = PLTStateNone
            | PLTStateV0
            | PLTStateV1
            deriving (Eq, Ord)

        pltStateVersionFor :: ProtocolVersion -> PLTStateVersion
        pltStateVersionFor P1 = PLTStateNone
        pltStateVersionFor P2 = PLTStateNone
        pltStateVersionFor P3 = PLTStateNone
        pltStateVersionFor P4 = PLTStateNone
        pltStateVersionFor P5 = PLTStateNone
        pltStateVersionFor P6 = PLTStateNone
        pltStateVersionFor P7 = PLTStateNone
        pltStateVersionFor P8 = PLTStateNone
        pltStateVersionFor P9 = PLTStateV0
        pltStateVersionFor P10 = PLTStateV0
        pltStateVersionFor P11 = PLTStateV1

        pltStatePresent :: PLTStateVersion -> Bool
        pltStatePresent PLTStateNone = False
        pltStatePresent PLTStateV0 = True
        pltStatePresent PLTStateV1 = True
        |]
 )

instance ToJSON ChainParametersVersion where
    toJSON = toJSON . chainParameterVersionToWord64

deriving instance Show ProtocolVersion

-- The constructors are ordered by protocol number, so 'maxBound' is the latest version.
deriving instance Bounded ProtocolVersion

deriving instance Show ChainParametersVersion

-- | Convert a protocol version to the corresponding 'Word64'.
protocolVersionToWord64 :: ProtocolVersion -> Word64
protocolVersionToWord64 P1 = 1
protocolVersionToWord64 P2 = 2
protocolVersionToWord64 P3 = 3
protocolVersionToWord64 P4 = 4
protocolVersionToWord64 P5 = 5
protocolVersionToWord64 P6 = 6
protocolVersionToWord64 P7 = 7
protocolVersionToWord64 P8 = 8
protocolVersionToWord64 P9 = 9
protocolVersionToWord64 P10 = 10
protocolVersionToWord64 P11 = 11

-- | Parse a 'Word64' as a 'ProtocolVersion'.
protocolVersionFromWord64 :: (MonadFail m) => Word64 -> m ProtocolVersion
protocolVersionFromWord64 1 = return P1
protocolVersionFromWord64 2 = return P2
protocolVersionFromWord64 3 = return P3
protocolVersionFromWord64 4 = return P4
protocolVersionFromWord64 5 = return P5
protocolVersionFromWord64 6 = return P6
protocolVersionFromWord64 7 = return P7
protocolVersionFromWord64 8 = return P8
protocolVersionFromWord64 9 = return P9
protocolVersionFromWord64 10 = return P10
protocolVersionFromWord64 11 = return P11
protocolVersionFromWord64 v = fail $ "Unknown protocol version: " ++ show v

-- | Convert a @ChainParametersVersion@ to the corresponding 'Word64'.
chainParameterVersionToWord64 :: ChainParametersVersion -> Word64
chainParameterVersionToWord64 ChainParametersV0 = 0
chainParameterVersionToWord64 ChainParametersV1 = 1
chainParameterVersionToWord64 ChainParametersV2 = 2
chainParameterVersionToWord64 ChainParametersV3 = 3
chainParameterVersionToWord64 ChainParametersV4 = 4

instance Serialize ProtocolVersion where
    put = putWord64be . protocolVersionToWord64
    get = protocolVersionFromWord64 =<< getWord64be

instance ToJSON ProtocolVersion where
    toJSON = toJSON . protocolVersionToWord64

instance FromJSON ProtocolVersion where
    parseJSON v = prependFailure "Protocol version" $ do
        x <- parseJSON v
        protocolVersionFromWord64 x

-- | An existentially quantified protocol version.
data SomeProtocolVersion where
    SomeProtocolVersion :: (IsProtocolVersion pv) => SProtocolVersion pv -> SomeProtocolVersion

-- | Promote a 'ProtocolVersion' to an 'SProtocolVersion'. This is wrapped in the existential
--  type 'SomeProtocolVersion'.
promoteProtocolVersion :: ProtocolVersion -> SomeProtocolVersion
promoteProtocolVersion P1 = SomeProtocolVersion SP1
promoteProtocolVersion P2 = SomeProtocolVersion SP2
promoteProtocolVersion P3 = SomeProtocolVersion SP3
promoteProtocolVersion P4 = SomeProtocolVersion SP4
promoteProtocolVersion P5 = SomeProtocolVersion SP5
promoteProtocolVersion P6 = SomeProtocolVersion SP6
promoteProtocolVersion P7 = SomeProtocolVersion SP7
promoteProtocolVersion P8 = SomeProtocolVersion SP8
promoteProtocolVersion P9 = SomeProtocolVersion SP9
promoteProtocolVersion P10 = SomeProtocolVersion SP10
promoteProtocolVersion P11 = SomeProtocolVersion SP11

-- | Demote an 'SProtocolVersion' to a 'ProtocolVersion'.
demoteProtocolVersion :: SProtocolVersion pv -> ProtocolVersion
demoteProtocolVersion = fromSing

-- | Constraint on a type level 'AccountVersion' that can be used to get a corresponding
--  'SAccountVersion' (see 'accountVersion'). (An alias for 'SingI'.)
type IsAccountVersion (av :: AccountVersion) = SingI av

-- | Constraint on a type level 'ChainParametersVersion' that can be used to get a corresponding
--  'SChainParametersVersion' (see 'chainParametersVersion'). (An alias for 'SingI'.)
type IsChainParametersVersion (cpv :: ChainParametersVersion) = SingI cpv

-- | Constraint on a type level 'AuthorizationsVersion' that can be used to get a corresponding
--  'SAuthorizationsVersion'.
type IsAuthorizationsVersion (auv :: AuthorizationsVersion) = SingI auv

-- | Constraint on a type level 'TransactionOutcomesVersion' that can be used to get a corresponding
--  'STransactionOutcomesVersion' (see 'transactionOutcomesVersion'). (An alias for 'SingI'.)
type IsTransactionOutcomesVersion (tov :: TransactionOutcomesVersion) = SingI tov

-- | Constraint on a type level 'BlockHashVersion' that can be used to get a corresponding
--  'SBlockHashVersion' (see 'blockHashVersion'). (An alias for 'SingI'.)
type IsBlockHashVersion (bhv :: BlockHashVersion) = SingI bhv

-- | Constraint on a type level 'ProtocolVersion' that can be used to get a corresponding
--  'SProtocolVersion' (see 'protocolVersion'). This wraps 'SingI', but also
--  has constraints on the 'ChainParametersVersionFor', 'AccountVersionFor' and
--  'TransactionOutcomesVersionFor' the protocol version. (This facilitates cases where those
--  constraints are needed.)
--
--  This is implemented as a typeclass (with a single instance) rather than a synonym because
--  otherwise instances that require 'IsProtocolVersion' as a constraint would have "illegal nested
--  constraints", requiring @UndecidableInstances@.
class
    ( SingI pv,
      IsChainParametersVersion (ChainParametersVersionFor pv),
      IsAuthorizationsVersion (AuthorizationsVersionFor pv),
      IsCompatibleAuthorizationsVersion (ChainParametersVersionFor pv) (AuthorizationsVersionFor pv) ~ 'True,
      IsAccountVersion (AccountVersionFor pv),
      IsTransactionOutcomesVersion (TransactionOutcomesVersionFor pv),
      IsBlockHashVersion (BlockHashVersionFor pv),
      IsPLTStateVersion (PltStateVersionFor pv),
      PltStatePresent (PltStateVersionFor pv) ~ SupportsPLT (AccountVersionFor pv)
    ) =>
    IsProtocolVersion (pv :: ProtocolVersion)

instance
    ( SingI pv,
      IsChainParametersVersion (ChainParametersVersionFor pv),
      IsAuthorizationsVersion (AuthorizationsVersionFor pv),
      IsCompatibleAuthorizationsVersion (ChainParametersVersionFor pv) (AuthorizationsVersionFor pv) ~ 'True,
      IsAccountVersion (AccountVersionFor pv),
      IsTransactionOutcomesVersion (TransactionOutcomesVersionFor pv),
      IsBlockHashVersion (BlockHashVersionFor pv),
      IsPLTStateVersion (PltStateVersionFor pv),
      PltStatePresent (PltStateVersionFor pv) ~ SupportsPLT (AccountVersionFor pv)
    ) =>
    IsProtocolVersion (pv :: ProtocolVersion)

-- | Produce the singleton 'SProtocolVersion' from an 'IsProtocolVersion' constraint.
protocolVersion :: (IsProtocolVersion pv) => SProtocolVersion pv
protocolVersion = sing

-- | Type class for monads that have an associated 'ProtocolVersion'.
class (IsProtocolVersion (MPV m)) => MonadProtocolVersion (m :: Type -> Type) where
    type MPV m :: ProtocolVersion

instance (MonadProtocolVersion m) => MonadProtocolVersion (MaybeT m) where
    type MPV (MaybeT m) = MPV m

instance (MonadProtocolVersion m) => MonadProtocolVersion (ExceptT e m) where
    type MPV (ExceptT e m) = MPV m

instance (MonadProtocolVersion m) => MonadProtocolVersion (ReaderT r m) where
    type MPV (ReaderT r m) = MPV m

instance (MonadProtocolVersion m) => MonadProtocolVersion (PutT m) where
    type MPV (PutT m) = MPV m

-- | Produce the singleton 'SAccountVersion' from an 'IsAccountVersion' constraint.
accountVersion :: (IsAccountVersion av) => SAccountVersion av
accountVersion = sing

-- | Produce the singleton 'SChainParametersVersion' from an 'IsChainParametersVersion' constraint.
chainParametersVersion :: (IsChainParametersVersion cpv) => SChainParametersVersion cpv
chainParametersVersion = sing

-- | Produce the singleton 'SAuthorizationsVersion' from an 'IsAuthorizationsVersion' constraint.
authorizationsVersion :: (IsAuthorizationsVersion auv) => SAuthorizationsVersion auv
authorizationsVersion = sing

-- | Produce the singleton 'STransactionOutcomesVersion' from an 'IsTransactionOutcomesVersion' constraint.
transactionOutcomesVersion :: (IsTransactionOutcomesVersion tov) => STransactionOutcomesVersion tov
transactionOutcomesVersion = sing

-- | Demote a singleton 'SChainParametersVersion' to a 'ChainParametersVersion'.
demoteChainParameterVersion :: SChainParametersVersion cpv -> ChainParametersVersion
demoteChainParameterVersion = fromSing

-- | Produce the singleton 'SBlockHashVersion' from an 'IsBlockHashVersion' constraint.
blockHashVersion :: (IsBlockHashVersion bhv) => SBlockHashVersion bhv
blockHashVersion = sing

-- | This type family indicates when a 'ChainParametersVersion' and 'AuthorizationsVersion' are compatible,
--  that is, there is a protocol version associated with both.
type family IsCompatibleAuthorizationsVersion cpv auv where
    IsCompatibleAuthorizationsVersion ChainParametersV0 AuthorizationsVersion0 = True
    IsCompatibleAuthorizationsVersion ChainParametersV1 AuthorizationsVersion1 = True
    IsCompatibleAuthorizationsVersion ChainParametersV2 AuthorizationsVersion1 = True
    IsCompatibleAuthorizationsVersion ChainParametersV3 AuthorizationsVersion1 = True
    IsCompatibleAuthorizationsVersion ChainParametersV3 AuthorizationsVersion2 = True
    IsCompatibleAuthorizationsVersion ChainParametersV4 AuthorizationsVersion3 = True
    IsCompatibleAuthorizationsVersion _ _ = False

-- | Constraint that an account version supports delegation.
type AVSupportsDelegation (av :: AccountVersion) =
    Assert
        (SupportsDelegation av)
        (TypeError (Text "Account version " :<>: ShowType av :<>: Text " must support delegation"))

-- | Constraint that a protocol version supports delegation.
type PVSupportsDelegation (pv :: ProtocolVersion) = AVSupportsDelegation (AccountVersionFor pv)

-- | A GADT that covers the cases for whether an account version supports delegation or not.
--  The case that it doesn't is limited to 'AccountV0', and in the other case, this provides an
--  instance of 'AVSupportsDelegation'.
data SAVDelegationSupport (av :: AccountVersion) where
    SAVDelegationNotSupported :: SAVDelegationSupport 'AccountV0
    SAVDelegationSupported :: (AVSupportsDelegation av) => SAVDelegationSupport av

-- | Determine if delegation is supported at the account version.
delegationSupport :: forall av. (IsAccountVersion av) => SAVDelegationSupport av
{-# INLINE delegationSupport #-}
delegationSupport = case accountVersion @av of
    SAccountV0 -> SAVDelegationNotSupported
    SAccountV1 -> SAVDelegationSupported
    SAccountV2 -> SAVDelegationSupported
    SAccountV3 -> SAVDelegationSupported
    SAccountV4 -> SAVDelegationSupported
    SAccountV5 -> SAVDelegationSupported

-- | Whether the protocol supports delegation functionality.
protocolSupportsDelegation :: SProtocolVersion pv -> Bool
{-# INLINE protocolSupportsDelegation #-}
protocolSupportsDelegation spv = case sSupportsDelegation (sAccountVersionFor spv) of
    STrue -> True
    SFalse -> False

-- | Whether the protocol supports suspending/resuming validators.
protocolSupportsSuspend :: SProtocolVersion pv -> Bool
{-# INLINE protocolSupportsSuspend #-}
protocolSupportsSuspend spv = case sSupportsValidatorSuspension (sAccountVersionFor spv) of
    STrue -> True
    SFalse -> False

-- | Constraint that an account version supports validator suspension.
type AVSupportsValidatorSuspension (av :: AccountVersion) =
    SupportsValidatorSuspension av ~ 'True

-- | Constraint that a protocol version supports validator suspension.
type PVSupportsValidatorSuspension (pv :: ProtocolVersion) =
    AVSupportsValidatorSuspension (AccountVersionFor pv)

-- | Constraint that an account version supports protocol level tokens.
type AVSupportsPLT (av :: AccountVersion) =
    SupportsPLT av ~ 'True

-- | Whether the protocol version supports Protocol Level Tokens (PLT).
protocolSupportsPLT :: SProtocolVersion pv -> Bool
{-# INLINE protocolSupportsPLT #-}
protocolSupportsPLT spv = fromSing $ sSupportsPLT (sAccountVersionFor spv)

-- | Constraint that a protocol version supports protocol level tokens.
type PVSupportsPLT (pv :: ProtocolVersion) =
    (AVSupportsPLT (AccountVersionFor pv))

-- | Constraint that a protocol version supports protocol level tokens and
-- that the PLT state is managed in Haskell (the alternative is that it is managed in Rust).
type PVSupportsHaskellManagedPLT (pv :: ProtocolVersion) =
    (PVSupportsPLT pv, PltStateVersionFor pv ~ 'PLTStateV0)

-- | Constraint that a protocol version supports protocol level tokens and
-- that the PLT state is managed in Rust (the alternative is that it is managed in Haskell).
type PVSupportsRustManagedPLT (pv :: ProtocolVersion) =
    (PVSupportsPLT pv, PltStateVersionFor pv ~ 'PLTStateV1)

-- | Whether a protocol version supports Rust-managed external chain parameters.
type family SupportsRustManagedECP (pv :: ProtocolVersion) :: Bool where
    SupportsRustManagedECP pv =
        SupportsRustManagedECPForAuthorizations (AuthorizationsVersionFor pv)

type family SupportsRustManagedECPForAuthorizations (auv :: AuthorizationsVersion) :: Bool where
    SupportsRustManagedECPForAuthorizations 'AuthorizationsVersion3 = 'True
    SupportsRustManagedECPForAuthorizations _ = 'False

-- | Singleton counterpart of 'SupportsRustManagedECP'.
sSupportsRustManagedECP :: SProtocolVersion pv -> SBool (SupportsRustManagedECP pv)
sSupportsRustManagedECP spv = case sAuthorizationsVersionFor spv of
    SAuthorizationsVersion0 -> SFalse
    SAuthorizationsVersion1 -> SFalse
    SAuthorizationsVersion2 -> SFalse
    SAuthorizationsVersion3 -> STrue

-- | Constraint that a protocol version supports Rust-managed external chain
-- parameters.
type PVSupportsRustManagedECP (pv :: ProtocolVersion) =
    (PVSupportsRustManagedPLT pv, SupportsRustManagedECP pv ~ 'True)

-- | Constraint on a type level 'PLTStateVersion' that can be used to get a corresponding
--  'SPLTStateVersion' (see 'pltStateVersion'). (An alias for 'SingI'.)
type IsPLTStateVersion (pltsv :: PLTStateVersion) = SingI pltsv

-- | Produce the singleton 'SPLTStateVersion' from an 'IsPLTStateVersion' constraint.
pltStateVersion :: (IsPLTStateVersion pltsv) => SPLTStateVersion pltsv
pltStateVersion = sing

-- | Constraint that an account version supports flexible cooldown.
--
-- Note, we do not use 'Assert' here, since that results in a weaker constraint that requires
-- pattern matching on the 'AccountVersion' to fully recover the equality constraint.
type AVSupportsFlexibleCooldown (av :: AccountVersion) =
    SupportsFlexibleCooldown av ~ 'True

-- | Constraint that a protocol version supports flexible cooldown.
type PVSupportsFlexibleCooldown (pv :: ProtocolVersion) =
    AVSupportsFlexibleCooldown (AccountVersionFor pv)

-- | Whether the protocol version supports memo functionality.
--  (Memos are supported in 'P2' onwards.)
supportsMemo :: SProtocolVersion pv -> Bool
supportsMemo SP1 = False
supportsMemo SP2 = True
supportsMemo SP3 = True
supportsMemo SP4 = True
supportsMemo SP5 = True
supportsMemo SP6 = True
supportsMemo SP7 = True
supportsMemo SP8 = True
supportsMemo SP9 = True
supportsMemo SP10 = True
supportsMemo SP11 = True

-- | Whether the protocol version supports account aliases.
--  (Account aliases are supported in 'P3' onwards.)
supportsAccountAliases :: SProtocolVersion pv -> Bool
supportsAccountAliases SP1 = False
supportsAccountAliases SP2 = False
supportsAccountAliases SP3 = True
supportsAccountAliases SP4 = True
supportsAccountAliases SP5 = True
supportsAccountAliases SP6 = True
supportsAccountAliases SP7 = True
supportsAccountAliases SP8 = True
supportsAccountAliases SP9 = True
supportsAccountAliases SP10 = True
supportsAccountAliases SP11 = True

-- | Whether the protocol version permits new V0 module deployments and
--  instance initializations. Existing V0 instances can still run from 'P11' onward.
supportsV0ContractCreation :: SProtocolVersion pv -> Bool
supportsV0ContractCreation spv = demoteProtocolVersion spv < P11

-- | Whether the protocol version supports V1 smart contracts.
--  (V1 contracts are supported in 'P4' onwards.)
supportsV1Contracts :: SProtocolVersion pv -> Bool
supportsV1Contracts SP1 = False
supportsV1Contracts SP2 = False
supportsV1Contracts SP3 = False
supportsV1Contracts SP4 = True
supportsV1Contracts SP5 = True
supportsV1Contracts SP6 = True
supportsV1Contracts SP7 = True
supportsV1Contracts SP8 = True
supportsV1Contracts SP9 = True
supportsV1Contracts SP10 = True
supportsV1Contracts SP11 = True

-- | Whether the protocol version supports delegation.
--  (Delegation is supported in 'P4' onwards.)
supportsDelegationPV :: SProtocolVersion pv -> Bool
supportsDelegationPV SP1 = False
supportsDelegationPV SP2 = False
supportsDelegationPV SP3 = False
supportsDelegationPV SP4 = True
supportsDelegationPV SP5 = True
supportsDelegationPV SP6 = True
supportsDelegationPV SP7 = True
supportsDelegationPV SP8 = True
supportsDelegationPV SP9 = True
supportsDelegationPV SP10 = True
supportsDelegationPV SP11 = True

-- | Whether the protocol version supports upgradable smart contracts.
--  (Supported in 'P5' and onwards)
supportsUpgradableContracts :: SProtocolVersion pv -> Bool
supportsUpgradableContracts spv = case spv of
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> True
    SP6 -> True
    SP7 -> True
    SP8 -> True
    SP9 -> True
    SP10 -> True
    SP11 -> True

-- | Whether the protocol version supports chain queries in smart contracts.
--  (Supported in 'P5' and onwards)
supportsChainQueryContracts :: SProtocolVersion pv -> Bool
supportsChainQueryContracts spv = case spv of
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> True
    SP6 -> True
    SP7 -> True
    SP8 -> True
    SP9 -> True
    SP10 -> True
    SP11 -> True

-- | Whether the protocol version supports sign extension instructions for V1
--  contracts. (Supported in 'P6' and onwards)
supportsSignExtensionInstructions :: SProtocolVersion pv -> Bool
supportsSignExtensionInstructions spv = case spv of
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> False
    SP6 -> True
    SP7 -> True
    SP8 -> True
    SP9 -> True
    SP10 -> True
    SP11 -> True

-- | Whether the protocol version allows globals in data and element sections of
--  Wasm modules for V1 contracts. (Supported before 'P6')
supportsGlobalsInInitSections :: SProtocolVersion pv -> Bool
supportsGlobalsInInitSections spv = case spv of
    SP1 -> True
    SP2 -> True
    SP3 -> True
    SP4 -> True
    SP5 -> True
    SP6 -> False
    SP7 -> False
    SP8 -> False
    SP9 -> False
    SP10 -> False
    SP11 -> False

-- | Whether the protocol version specifies that custom section should not be
--  counted towards module size when executing V1 contracts.
omitCustomSectionFromSize :: SProtocolVersion pv -> Bool
omitCustomSectionFromSize = supportsSignExtensionInstructions

-- | Whether the protocol version supports account signature checks and account key queries
--  from smart contracts.
--  (Supported in 'P6' and onwards)
supportsAccountSignatureChecks :: SProtocolVersion pv -> Bool
supportsAccountSignatureChecks spv = case spv of
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> False
    SP6 -> True
    SP7 -> True
    SP8 -> True
    SP9 -> True
    SP10 -> True
    SP11 -> True

-- | Whether the protocol version supports querying a smart contract's module reference and name
--  from smart contracts.
--  (Supported in 'P7' and onwards.)
supportsContractInspectionQueries :: SProtocolVersion pv -> Bool
supportsContractInspectionQueries = \case
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> False
    SP6 -> False
    SP7 -> True
    SP8 -> True
    SP9 -> True
    SP10 -> True
    SP11 -> True

-- | Whether to apply runtime copy instruction metering. This was a temporary solution used to "hotfix" P10
-- before the cost configuration could be changed on P11 to charge non-zero cost for local set/tee WASM
-- instructions.
applyCopyMetering :: SProtocolVersion pv -> Bool
applyCopyMetering = \case
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> False
    SP6 -> False
    SP7 -> False
    SP8 -> False
    SP9 -> False
    SP10 -> True
    SP11 -> True

-- | Whether the protocol version supports encrypting balances and sending encrypted transfers.
--  (Disabled in 'P7' and onwards.)
supportsEncryptedTransfers :: SProtocolVersion pv -> Bool
supportsEncryptedTransfers = \case
    SP1 -> True
    SP2 -> True
    SP3 -> True
    SP4 -> True
    SP5 -> True
    SP6 -> True
    SP7 -> False
    SP8 -> False
    SP9 -> False
    SP10 -> False
    SP11 -> False

-- | Whether the protocol version supports unscoped token updates.
--  (Enabled from 'P11' and onwards.)
supportsUnscopedTokenUpdate :: SProtocolVersion pv -> Bool
supportsUnscopedTokenUpdate = \case
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> False
    SP6 -> False
    SP7 -> False
    SP8 -> False
    SP9 -> False
    SP10 -> False
    SP11 -> True

-- | Whether the protocol version supports protocol-level locks.
--  (Enabled from 'P11' and onwards.)
supportsPLTLocks :: SProtocolVersion pv -> Bool
supportsPLTLocks = \case
    SP1 -> False
    SP2 -> False
    SP3 -> False
    SP4 -> False
    SP5 -> False
    SP6 -> False
    SP7 -> False
    SP8 -> False
    SP9 -> False
    SP10 -> False
    SP11 -> True
