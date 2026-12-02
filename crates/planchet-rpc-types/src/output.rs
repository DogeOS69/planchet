use crate::{RpcAmount, TransactionOutput, TxOut, wallet::Unspent};
use core::fmt;
use planchet_consensus::TxOut as ConsensusTxOut;

/// An RPC output's script content is malformed hex: nested `scriptPubKey.hex`
/// for transaction/gettxout outputs, or the flat `scriptPubKey` wallet field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxOutConversionError {
    /// The script hex contains a non-ASCII-hex byte or an incomplete pair.
    InvalidScriptHex,
}

impl fmt::Display for TxOutConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScriptHex => f.write_str("output script must contain ASCII hex pairs"),
        }
    }
}

impl core::error::Error for TxOutConversionError {}

impl TxOut {
    /// Convert this `gettxout` observation into an owned wire output.
    ///
    /// Available with the `consensus` feature. Preserves the exact koinu value
    /// and raw script bytes. RPC metadata is ignored and no script policy is applied.
    ///
    /// # Errors
    /// Returns [`TxOutConversionError::InvalidScriptHex`] unless `scriptPubKey.hex`
    /// consists of ASCII hex pairs in either case. An empty script is valid.
    pub fn try_to_consensus(&self) -> Result<ConsensusTxOut, TxOutConversionError> {
        convert_output(&self.value, &self.script_pub_key.hex)
    }
}

impl TransactionOutput {
    /// Convert this verbose or decoded transaction output into an owned wire output.
    ///
    /// Available with the `consensus` feature. Preserves the exact koinu value
    /// and raw script bytes. RPC metadata, including `n`, is ignored and no
    /// script policy is applied.
    ///
    /// # Errors
    /// Returns [`TxOutConversionError::InvalidScriptHex`] unless `scriptPubKey.hex`
    /// consists of ASCII hex pairs in either case. An empty script is valid.
    pub fn try_to_consensus(&self) -> Result<ConsensusTxOut, TxOutConversionError> {
        convert_output(&self.value, &self.script_pub_key.hex)
    }
}

impl Unspent {
    /// Convert this `listunspent` observation into an owned wire output.
    ///
    /// Available with the `consensus` feature. Like [`TxOut::try_to_consensus`],
    /// preserves the exact koinu amount and raw script bytes. Core's wallet
    /// `scriptPubKey` is a flat hex string. Wallet metadata, including
    /// `spendable`, `solvable`, and `redeemScript`, is ignored; no script or
    /// wallet policy is applied.
    ///
    /// # Errors
    /// Returns [`TxOutConversionError::InvalidScriptHex`] unless `scriptPubKey`
    /// consists of ASCII hex pairs in either case. An empty script is valid.
    pub fn try_to_consensus(&self) -> Result<ConsensusTxOut, TxOutConversionError> {
        convert_output(&self.amount, &self.script_pub_key)
    }
}

fn convert_output(
    value: &RpcAmount,
    script_hex: &str,
) -> Result<ConsensusTxOut, TxOutConversionError> {
    let script_pubkey = base16ct::mixed::decode_vec(script_hex)
        .map_err(|_| TxOutConversionError::InvalidScriptHex)?;
    Ok(ConsensusTxOut {
        value: value.koinu(),
        script_pubkey,
    })
}
