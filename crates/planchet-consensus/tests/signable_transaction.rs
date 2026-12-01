#![cfg(feature = "alloc")]

use planchet_consensus::sighash::{SighashError, SighashType, SignableTransaction};
use planchet_primitives::{OutPoint, Txid};

const MODES: [SighashType; 6] = [
    SighashType::All,
    SighashType::None,
    SighashType::Single,
    SighashType::AllAnyoneCanPay,
    SighashType::NoneAnyoneCanPay,
    SighashType::SingleAnyoneCanPay,
];

// Stand-ins for already-decoded third-party types. These do not implement Clone;
// the adapter never builds, encodes or decodes a Planchet transaction.
struct HostInput {
    txid: [u8; 32],
    vout: u32,
    sequence: u32,
}

struct HostOutput {
    amount: u64,
    script: Vec<u8>,
}

struct HostTransaction {
    version: i32,
    locktime: u32,
    inputs: Vec<HostInput>,
    outputs: Vec<HostOutput>,
}

struct SigningView<'a>(&'a HostTransaction);

impl SignableTransaction for SigningView<'_> {
    fn signing_version(&self) -> i32 {
        self.0.version
    }

    fn signing_lock_time(&self) -> u32 {
        self.0.locktime
    }

    fn signing_inputs(&self) -> impl ExactSizeIterator<Item = (OutPoint, u32)> {
        self.0.inputs.iter().map(|input| {
            (
                OutPoint::new(Txid::from_wire_bytes(input.txid), input.vout),
                input.sequence,
            )
        })
    }

    fn signing_outputs(&self) -> impl ExactSizeIterator<Item = (u64, &[u8])> {
        self.0
            .outputs
            .iter()
            .map(|output| (output.amount, output.script.as_slice()))
    }
}

fn host_transaction() -> HostTransaction {
    HostTransaction {
        version: -2,
        locktime: 0xfedcba98,
        inputs: vec![
            HostInput {
                txid: [1; 32],
                vout: 7,
                sequence: 123,
            },
            HostInput {
                txid: [2; 32],
                vout: 9,
                sequence: 456,
            },
        ],
        outputs: vec![
            HostOutput {
                amount: 123_456_789,
                script: vec![],
            },
            HostOutput {
                amount: 987_654_321,
                script: vec![0x51],
            },
        ],
    }
}

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn third_party_newtype_matches_independent_six_mode_corpus() {
    let tx = host_transaction();
    let view = SigningView(&tx);
    // Output scripts are borrowed from the host, rather than copied.
    assert_eq!(
        view.signing_outputs().nth(1).unwrap().1.as_ptr(),
        tx.outputs[1].script.as_ptr()
    );
    for row in include_str!("fixtures/signable-sighash.tsv")
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = row.split_whitespace().collect();
        let index = fields[0].parse().unwrap();
        let mode =
            SighashType::from_u32(u32::from_str_radix(&fields[1][2..], 16).unwrap()).unwrap();
        let digest = view
            .signature_hash(index, &[0xab, 1, 0xab, 0x51, 0xab], mode)
            .unwrap();
        assert_eq!(digest.as_ref(), hex(fields[2]), "{row}");
    }
}

#[test]
fn third_party_newtype_rejects_missing_inputs_and_single_outputs() {
    let mut tx = host_transaction();
    for output_count in (0..=2).rev() {
        tx.outputs.truncate(output_count);
        for mode in MODES {
            for index in [0, 1, 2, usize::MAX] {
                let expected = if index >= tx.inputs.len() {
                    SighashError::InputIndex
                } else if mode.is_single() && index >= output_count {
                    SighashError::SingleWithoutOutput
                } else {
                    continue;
                };
                assert_eq!(
                    SigningView(&tx).signature_hash(index, &[], mode),
                    Err(expected)
                );
            }
        }
    }
    tx.inputs.clear();
    for mode in MODES {
        assert_eq!(
            SigningView(&tx).signature_hash(0, &[], mode),
            Err(SighashError::InputIndex)
        );
    }
}
