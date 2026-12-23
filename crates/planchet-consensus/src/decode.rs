//! Decode policies, resource budgets and errors shared by wire decoders.
use core::fmt;

/// Dogecoin Core's largest serialized count or length (`MAX_SIZE`, 0x02000000).
/// Core's `ReadCompactSize` rejects any larger value while reading.
pub const MAX_SIZE: usize = 0x0200_0000;

/// What a decoder accepts. Resource budgets are separate ([`DecodeLimits`]).
///
/// The policy is a value, not a feature: both modes use one scan, and the
/// strict mode adds tests to it. A node uses [`DecodePolicy::CoreExact`] with
/// [`DecodeLimits::core`]; a wallet keeps the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodePolicy {
    /// Follow Dogecoin Core 1.14.9's network reader for transactions and
    /// block transaction lists. Both policies use [`crate::WireHeader`] for
    /// AuxPoW, including its stricter [`crate::ParentCoinbaseRef`] contract.
    /// See [`crate::check`] for validity checks after the read.
    CoreExact,
    /// Accept a documented subset of [`DecodePolicy::CoreExact`]: every input
    /// accepted here is accepted by `CoreExact` with the same fields and the
    /// same consumed length, provided the budgets lie within the Core-exact
    /// envelope ([`DecodeLimits::core`]). The default.
    Strict(Strictness),
}

impl Default for DecodePolicy {
    fn default() -> Self {
        Self::Strict(Strictness::default())
    }
}

/// One field for each documented rule by which [`DecodePolicy::Strict`]
/// accepts less than [`DecodePolicy::CoreExact`].
///
/// [`Strictness::default`] sets every field, the behaviour of the existing
/// decoders. Clearing one field accepts what Core's reader accepts for that
/// rule alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Strictness {
    /// A block transaction uses the legacy form: no marker and flags, no
    /// witness stacks. Rejection reports [`DecodeError::WitnessNotAllowed`].
    /// Core's reader also accepts the extended form in a block. This field
    /// concerns block transactions ([`crate::TxRef`], [`crate::BlockRef`]);
    /// [`crate::TransactionIds`] accepts both forms in every policy.
    pub legacy_block_transactions: bool,
    /// A transaction has an input and a block has a transaction. Rejection
    /// reports [`DecodeError::MissingInputs`] or [`DecodeError::EmptyBlock`].
    /// Core's reader accepts both empty lists; Core's `CheckTransaction` and
    /// `CheckBlock` reject them after the read
    /// ([`crate::check::check_transaction`], [`crate::check::check_block`]).
    pub nonempty_lists: bool,
}

impl Default for Strictness {
    fn default() -> Self {
        Self::all()
    }
}

impl Strictness {
    /// Every field set: the behaviour of the existing decoders.
    pub const fn all() -> Self {
        Self {
            legacy_block_transactions: true,
            nonempty_lists: true,
        }
    }
    /// No field set. With [`DecodeLimits::core`], this accepts what
    /// [`DecodePolicy::CoreExact`] accepts, but is still reported as strict.
    pub const fn none() -> Self {
        Self {
            legacy_block_transactions: false,
            nonempty_lists: false,
        }
    }
}

/// A decode policy with its resource budgets, for the `_with` decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeOptions {
    pub policy: DecodePolicy,
    pub limits: DecodeLimits,
}

impl Default for DecodeOptions {
    /// The strict policy and the wallet budgets: the existing decoders.
    fn default() -> Self {
        Self::new(DecodePolicy::default(), DecodeLimits::default())
    }
}

impl DecodeOptions {
    pub const fn new(policy: DecodePolicy, limits: DecodeLimits) -> Self {
        Self { policy, limits }
    }
    /// The strict policy with the given budgets: what the decoders without
    /// `_with` use.
    pub fn strict(limits: DecodeLimits) -> Self {
        Self::new(DecodePolicy::default(), limits)
    }
    /// [`DecodePolicy::CoreExact`] with [`DecodeLimits::core`]: what a node uses.
    /// The caller still bounds the input, for example to 4,000,000 bytes for
    /// a network message (Core's `MAX_PROTOCOL_MESSAGE_LENGTH`).
    pub fn core_exact() -> Self {
        Self::new(DecodePolicy::CoreExact, DecodeLimits::core())
    }
}

/// The rules of one transaction scan, resolved from a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxRules {
    /// Reject counts above [`MAX_SIZE`] as Core's reader does.
    pub core_sizes: bool,
    pub legacy_only: bool,
    pub nonempty_inputs: bool,
}

impl TxRules {
    /// Rules for a transaction in a block (`TxRef`, `BlockRef`).
    pub(crate) fn block(policy: DecodePolicy) -> Self {
        match policy {
            DecodePolicy::CoreExact => Self {
                core_sizes: true,
                legacy_only: false,
                nonempty_inputs: false,
            },
            DecodePolicy::Strict(s) => Self {
                core_sizes: false,
                legacy_only: s.legacy_block_transactions,
                nonempty_inputs: s.nonempty_lists,
            },
        }
    }
    /// Rules for a standalone signed transaction (`TransactionIds`), which
    /// accepts both serialization forms in every policy.
    pub(crate) fn standalone(policy: DecodePolicy) -> Self {
        Self {
            legacy_only: false,
            ..Self::block(policy)
        }
    }
}

/// Explicit application budgets. Every byte/count limit is checked before use.
/// Prefix decoders bound the consumed object, not the supplied suffix.
///
/// [`DecodeLimits::default`] holds wallet budgets. [`DecodeLimits::core`]
/// holds the envelope of Core's reader. An input beyond a budget gives
/// [`DecodeError::LimitExceeded`], which is not a read error of Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_tx_bytes: usize,
    pub max_inputs: usize,
    pub max_outputs: usize,
    pub max_script_bytes: usize,
    pub max_block_bytes: usize,
    pub max_block_txs: usize,
    pub max_header_bytes: usize,
    pub max_parent_coinbase_bytes: usize,
    pub max_merkle_branch_hashes: usize,
    /// Aggregate witness elements across all inputs of one transaction.
    pub max_witness_items: usize,
    pub max_witness_item_bytes: usize,
    /// Aggregate serialized witness bytes, including counts and item lengths.
    pub max_witness_bytes: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_tx_bytes: 1_000_000,
            max_inputs: 25_000,
            max_outputs: 100_000,
            max_script_bytes: 1_000_000,
            max_block_bytes: 8_000_000,
            max_block_txs: 100_000,
            max_header_bytes: 4_100_000,
            max_parent_coinbase_bytes: 4_000_000,
            max_merkle_branch_hashes: 32,
            max_witness_items: 100_000,
            max_witness_item_bytes: 4_000_000,
            max_witness_bytes: 4_000_000,
        }
    }
}

impl DecodeLimits {
    /// The envelope of Dogecoin Core 1.14.9's reader for transactions and
    /// blocks: each count and length is at most [`MAX_SIZE`], and the bytes
    /// are bounded by the length of the input alone. The caller bounds the
    /// input; Core's `CheckBlock` applies the block size limit after the read
    /// ([`crate::check::check_block`]).
    ///
    /// Header bytes, parent coinbase bytes and Merkle branch lengths keep
    /// their [`DecodeLimits::default`] budgets. The parent uses the same
    /// output, script and witness limits as the block transactions.
    pub const fn core() -> Self {
        Self {
            max_tx_bytes: usize::MAX,
            max_inputs: MAX_SIZE,
            max_outputs: MAX_SIZE,
            max_script_bytes: MAX_SIZE,
            max_block_bytes: usize::MAX,
            max_block_txs: MAX_SIZE,
            max_header_bytes: 4_100_000,
            max_parent_coinbase_bytes: 4_000_000,
            max_merkle_branch_hashes: 32,
            max_witness_items: usize::MAX,
            max_witness_item_bytes: MAX_SIZE,
            max_witness_bytes: usize::MAX,
        }
    }
}

/// Byte offsets are relative to the object being decoded (a nested transaction
/// has its own origin). Output value bits are preserved without monetary checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    UnexpectedEof {
        offset: usize,
    },
    NonMinimalCompactSize {
        offset: usize,
    },
    LengthOverflow {
        offset: usize,
    },
    LimitExceeded {
        resource: &'static str,
        limit: usize,
    },
    TrailingBytes {
        consumed: usize,
        total: usize,
    },
    MissingInputs,
    WitnessNotAllowed,
    UnknownWitnessFlags {
        flags: u8,
    },
    NotCoinbase,
    EmptyBlock,
    BufferTooSmall {
        needed: usize,
        available: usize,
    },
    /// A count or length above [`MAX_SIZE`], which Core's reader rejects
    /// ("size too large"). Reported under [`DecodePolicy::CoreExact`].
    SizeTooLarge {
        offset: usize,
    },
}

impl DecodeError {
    /// True when the error comes from a strict rule or a budget, so Core's
    /// reader may still accept the bytes: [`Self::WitnessNotAllowed`],
    /// [`Self::MissingInputs`], [`Self::EmptyBlock`], [`Self::NotCoinbase`]
    /// and [`Self::LimitExceeded`]. The AuxPoW parent shape check applies
    /// even under [`DecodePolicy::CoreExact`].
    pub fn is_stricter_than_core(&self) -> bool {
        matches!(
            self,
            Self::WitnessNotAllowed
                | Self::MissingInputs
                | Self::EmptyBlock
                | Self::NotCoinbase
                | Self::LimitExceeded { .. }
        )
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { offset } => write!(f, "unexpected end at byte {offset}"),
            Self::NonMinimalCompactSize { offset } => {
                write!(f, "nonminimal CompactSize at byte {offset}")
            }
            Self::LengthOverflow { offset } => write!(f, "length overflow at byte {offset}"),
            Self::LimitExceeded { resource, limit } => {
                write!(f, "{resource} exceeds limit {limit}")
            }
            Self::TrailingBytes { consumed, total } => {
                write!(f, "trailing bytes after {consumed} of {total}")
            }
            Self::MissingInputs => f.write_str("legacy transaction has no inputs"),
            Self::WitnessNotAllowed => {
                f.write_str("witness encoding is not a native legacy transaction")
            }
            Self::UnknownWitnessFlags { flags } => write!(f, "unknown witness flags {flags:#x}"),
            Self::NotCoinbase => f.write_str("AuxPoW parent transaction is not a coinbase"),
            Self::EmptyBlock => f.write_str("block has no transactions"),
            Self::BufferTooSmall { needed, available } => {
                write!(f, "need {needed} output bytes, have {available}")
            }
            Self::SizeTooLarge { offset } => {
                write!(f, "size above MAX_SIZE at byte {offset}")
            }
        }
    }
}
impl core::error::Error for DecodeError {}

pub(crate) fn bound(value: usize, limit: usize, resource: &'static str) -> Result<(), DecodeError> {
    if value > limit {
        Err(DecodeError::LimitExceeded { resource, limit })
    } else {
        Ok(())
    }
}

pub(crate) fn exact(consumed: usize, total: usize) -> Result<(), DecodeError> {
    if consumed == total {
        Ok(())
    } else {
        Err(DecodeError::TrailingBytes { consumed, total })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Cursor<'a> {
    pub bytes: &'a [u8],
    pub pos: usize,
    limit: usize,
    resource: &'static str,
    core_sizes: bool,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8], limit: usize, resource: &'static str) -> Self {
        Self {
            bytes,
            pos: 0,
            limit,
            resource,
            core_sizes: false,
        }
    }
    pub fn with_policy(mut self, policy: DecodePolicy) -> Self {
        self.core_sizes = matches!(policy, DecodePolicy::CoreExact);
        self
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DecodeError::LengthOverflow { offset: self.pos })?;
        bound(end, self.limit, self.resource)?;
        let result = self
            .bytes
            .get(self.pos..end)
            .ok_or(DecodeError::UnexpectedEof { offset: self.pos })?;
        self.pos = end;
        Ok(result)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn count(&mut self, limit: usize, resource: &'static str) -> Result<usize, DecodeError> {
        let (value, size) = crate::compact_size::decode_compact_size(
            &self.bytes[self.pos..],
            u64::MAX,
        )
        .map_err(|e| match e {
            DecodeError::NonMinimalCompactSize { offset } => DecodeError::NonMinimalCompactSize {
                offset: self.pos + offset,
            },
            DecodeError::UnexpectedEof { offset } => DecodeError::UnexpectedEof {
                offset: self.pos + offset,
            },
            other => other,
        })?;
        self.take(size)?;
        if self.core_sizes && value > MAX_SIZE as u64 {
            return Err(DecodeError::SizeTooLarge {
                offset: self.pos - size,
            });
        }
        let value = usize::try_from(value).map_err(|_| DecodeError::LengthOverflow {
            offset: self.pos - size,
        })?;
        bound(value, limit, resource)?;
        Ok(value)
    }
    /// Preflight a vector's minimum wire size, preventing hostile-count loops.
    pub fn possible(&self, count: usize, minimum: usize) -> Result<(), DecodeError> {
        let remaining = self.bytes.len().min(self.limit).saturating_sub(self.pos);
        if count > remaining / minimum {
            Err(DecodeError::UnexpectedEof { offset: self.pos })
        } else {
            Ok(())
        }
    }
}
