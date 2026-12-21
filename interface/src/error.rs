#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MultisigError {
    InvalidInstructionData = 0x7100,
    InvalidAccountOwner = 0x7101,
    InvalidAccountLength = 0x7102,
    InvalidTreasuryPda = 0x7103,
    InvalidProposalPda = 0x7104,
    TreasuryAlreadyInitialized = 0x7105,
    TreasuryNotInitialized = 0x7106,
    ProposalAlreadyInitialized = 0x7107,
    ProposalNotInitialized = 0x7108,
    InvalidMemberCount = 0x7109,
    InvalidThreshold = 0x710A,
    InvalidTimelock = 0x710B,
    ZeroMerkleRoot = 0x710C,
    InvalidAmount = 0x710D,
    InvalidExpirySlot = 0x710E,
    TreasuryMismatch = 0x710F,
    MemberOutOfBounds = 0x7110,
    OtsIndexOutOfBounds = 0x7111,
    OtsKeyAlreadyUsed = 0x7112,
    DuplicateMemberApproval = 0x7113,
    DuplicateMemberCancel = 0x7114,
    InvalidWotsSignature = 0x7115,
    QuorumNotReached = 0x7116,
    TimelockNotElapsed = 0x7117,
    ProposalExpired = 0x7118,
    ProposalAlreadyExecuted = 0x7119,
    ProposalCancelled = 0x711A,
    DestinationMismatch = 0x711B,
    InsufficientTreasuryBalance = 0x711C,
    MathOverflow = 0x711D,
    InvalidSignatureCount = 0x711E,
}

impl From<MultisigError> for u32 {
    #[inline]
    fn from(e: MultisigError) -> u32 {
        e as u32
    }
}
