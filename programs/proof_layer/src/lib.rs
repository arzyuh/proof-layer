use anchor_lang::prelude::*;

declare_id!("2WLR1HXnXDYaFePojS4nLibL7WoBGGutRVt32pwzwSgw");

// ---------------------------------------------------------------------------
// Maximum IPFS CID length (CIDv1 base32 is ~59 chars; we allow 64 for safety)
// ---------------------------------------------------------------------------
pub const MAX_CID_LEN: usize = 64;

// ---------------------------------------------------------------------------
// Program
// ---------------------------------------------------------------------------

#[program]
pub mod proof_layer {
    use super::*;

    /// Register a new media asset on-chain.
    ///
    /// Creates a PDA `MediaRecord` seeded by the SHA-256 hash of the file.
    /// Because the hash is part of the seed, registering the same file twice
    /// is a no-op (the second call simply fails with `ConstraintSeeds`).
    pub fn register_media(
        ctx: Context<RegisterMedia>,
        sha256_hash: [u8; 32],
        ipfs_cid: String,
    ) -> Result<()> {
        require!(ipfs_cid.len() <= MAX_CID_LEN, ProofLayerError::CidTooLong);

        let record = &mut ctx.accounts.media_record;
        record.owner = ctx.accounts.owner.key();
        record.sha256_hash = sha256_hash;
        record.ipfs_cid = ipfs_cid.clone();
        record.timestamp = Clock::get()?.unix_timestamp;
        record.verification_count = 0;
        record.bump = ctx.bumps.media_record;

        emit!(MediaRegistered {
            owner: record.owner,
            sha256_hash: record.sha256_hash,
            ipfs_cid,
            timestamp: record.timestamp,
        });

        Ok(())
    }

    /// Verify an existing media asset.
    ///
    /// Creates a PDA `VerificationRecord` seeded by the media record's key and
    /// the verifier's wallet. One wallet can verify a given media record only
    /// once (idempotent — subsequent calls fail with `ConstraintSeeds`).
    ///
    /// Also increments the `verification_count` on the `MediaRecord`.
    pub fn verify_media(ctx: Context<VerifyMedia>) -> Result<()> {
        let media_record = &mut ctx.accounts.media_record;

        let verification = &mut ctx.accounts.verification_record;
        verification.verifier = ctx.accounts.verifier.key();
        verification.media_record = media_record.key();
        verification.timestamp = Clock::get()?.unix_timestamp;
        verification.bump = ctx.bumps.verification_record;

        media_record.verification_count =
            media_record.verification_count.saturating_add(1);

        emit!(MediaVerified {
            verifier: verification.verifier,
            media_record: verification.media_record,
            timestamp: verification.timestamp,
            verification_count: media_record.verification_count,
        });

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Account structs
// ---------------------------------------------------------------------------

/// On-chain provenance record for a registered media asset.
///
/// PDA seeds: ["media", sha256_hash]
#[account]
pub struct MediaRecord {
    /// Wallet that registered the media.
    pub owner: Pubkey,           // 32 bytes
    /// SHA-256 fingerprint of the raw media file.
    pub sha256_hash: [u8; 32],   // 32 bytes
    /// IPFS / Arweave content identifier (CIDv1 string, max 64 chars).
    pub ipfs_cid: String,        // 4 + MAX_CID_LEN bytes
    /// Unix timestamp of registration (seconds since epoch).
    pub timestamp: i64,          // 8 bytes
    /// Number of independent wallet verifications recorded.
    pub verification_count: u64, // 8 bytes
    /// PDA bump seed stored for cheap on-chain re-derivation.
    pub bump: u8,                // 1 byte
}

impl MediaRecord {
    /// Discriminator (8) + owner (32) + hash (32) + ipfs_cid (4 + 64)
    /// + timestamp (8) + verification_count (8) + bump (1)
    pub const SPACE: usize = 8 + 32 + 32 + (4 + MAX_CID_LEN) + 8 + 8 + 1;
}

/// On-chain record of a single wallet's verification of a media asset.
///
/// PDA seeds: ["verification", media_record_pubkey, verifier_pubkey]
#[account]
pub struct VerificationRecord {
    /// Wallet that performed the verification.
    pub verifier: Pubkey,       // 32 bytes
    /// The `MediaRecord` that was verified.
    pub media_record: Pubkey,   // 32 bytes
    /// Unix timestamp of the verification.
    pub timestamp: i64,         // 8 bytes
    /// PDA bump seed.
    pub bump: u8,               // 1 byte
}

impl VerificationRecord {
    /// Discriminator (8) + verifier (32) + media_record (32) + timestamp (8) + bump (1)
    pub const SPACE: usize = 8 + 32 + 32 + 8 + 1;
}

// ---------------------------------------------------------------------------
// Instruction contexts
// ---------------------------------------------------------------------------

#[derive(Accounts)]
#[instruction(sha256_hash: [u8; 32], ipfs_cid: String)]
pub struct RegisterMedia<'info> {
    /// The new provenance record. Seeded by the SHA-256 hash so that the same
    /// file cannot be registered twice under a different CID.
    #[account(
        init,
        payer = owner,
        space = MediaRecord::SPACE,
        seeds = [b"media", sha256_hash.as_ref()],
        bump
    )]
    pub media_record: Account<'info, MediaRecord>,

    /// The wallet registering the media — pays rent and becomes the owner.
    #[account(mut)]
    pub owner: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VerifyMedia<'info> {
    /// The existing provenance record to be verified.
    #[account(
        mut,
        seeds = [b"media", media_record.sha256_hash.as_ref()],
        bump = media_record.bump,
    )]
    pub media_record: Account<'info, MediaRecord>,

    /// A new per-(media, verifier) verification record.
    #[account(
        init,
        payer = verifier,
        space = VerificationRecord::SPACE,
        seeds = [
            b"verification",
            media_record.key().as_ref(),
            verifier.key().as_ref(),
        ],
        bump
    )]
    pub verification_record: Account<'info, VerificationRecord>,

    /// The wallet performing the verification — pays rent.
    #[account(mut)]
    pub verifier: Signer<'info>,

    pub system_program: Program<'info, System>,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

#[event]
pub struct MediaRegistered {
    pub owner: Pubkey,
    pub sha256_hash: [u8; 32],
    pub ipfs_cid: String,
    pub timestamp: i64,
}

#[event]
pub struct MediaVerified {
    pub verifier: Pubkey,
    pub media_record: Pubkey,
    pub timestamp: i64,
    pub verification_count: u64,
}

// ---------------------------------------------------------------------------
// Custom errors
// ---------------------------------------------------------------------------

#[error_code]
pub enum ProofLayerError {
    #[msg("IPFS CID exceeds the maximum allowed length of 64 characters.")]
    CidTooLong,
}
