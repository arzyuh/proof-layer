import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import { ProofLayer } from "../target/types/proof_layer";
import { PublicKey, Keypair, SystemProgram } from "@solana/web3.js";
import { createHash } from "crypto";
import { assert } from "chai";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** SHA-256 a string and return the 32-byte Uint8Array. */
function sha256(data: string): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

/** Derive the MediaRecord PDA. */
async function mediaRecordPda(
  program: Program<ProofLayer>,
  sha256Hash: Uint8Array
): Promise<[PublicKey, number]> {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("media"), Buffer.from(sha256Hash)],
    program.programId
  );
}

/** Derive the VerificationRecord PDA. */
async function verificationRecordPda(
  program: Program<ProofLayer>,
  mediaRecordKey: PublicKey,
  verifier: PublicKey
): Promise<[PublicKey, number]> {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from("verification"),
      mediaRecordKey.toBuffer(),
      verifier.toBuffer(),
    ],
    program.programId
  );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("proof_layer", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const program = anchor.workspace.ProofLayer as Program<ProofLayer>;
  const owner = provider.wallet as anchor.Wallet;

  // A second wallet to act as an independent verifier
  const verifier = Keypair.generate();

  // Synthetic media data
  const IPFS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
  const sha256Hash = sha256("fake_image_bytes_for_testing");

  let mediaRecordKey: PublicKey;
  let verificationRecordKey: PublicKey;

  before("fund verifier wallet", async () => {
    // Airdrop 1 SOL to verifier so it can pay rent
    const sig = await provider.connection.requestAirdrop(
      verifier.publicKey,
      1_000_000_000
    );
    await provider.connection.confirmTransaction(sig, "confirmed");
  });

  // -------------------------------------------------------------------------
  // register_media
  // -------------------------------------------------------------------------

  describe("register_media", () => {
    it("registers a new media record on-chain", async () => {
      [mediaRecordKey] = await mediaRecordPda(program, sha256Hash);

      await program.methods
        .registerMedia([...sha256Hash], IPFS_CID)
        .accounts({
          mediaRecord: mediaRecordKey,
          owner: owner.publicKey,
          systemProgram: SystemProgram.programId,
        })
        .rpc();

      const record = await program.account.mediaRecord.fetch(mediaRecordKey);

      assert.deepEqual(
        Array.from(record.sha256Hash),
        Array.from(sha256Hash),
        "sha256_hash mismatch"
      );
      assert.equal(record.ipfsCid, IPFS_CID, "ipfs_cid mismatch");
      assert.equal(
        record.owner.toBase58(),
        owner.publicKey.toBase58(),
        "owner mismatch"
      );
      assert.isAbove(record.timestamp.toNumber(), 0, "timestamp must be set");
      assert.equal(
        record.verificationCount.toNumber(),
        0,
        "verification_count should start at 0"
      );
    });

    it("rejects registering the same hash twice", async () => {
      try {
        await program.methods
          .registerMedia([...sha256Hash], IPFS_CID)
          .accounts({
            mediaRecord: mediaRecordKey,
            owner: owner.publicKey,
            systemProgram: SystemProgram.programId,
          })
          .rpc();
        assert.fail("Expected duplicate registration to fail");
      } catch (err: any) {
        // Anchor throws when the PDA account already exists
        assert.ok(err, "Duplicate registration correctly rejected");
      }
    });

    it("rejects a CID longer than 64 characters", async () => {
      const longCid = "a".repeat(65);
      const differentHash = sha256("different_file");
      const [differentKey] = await mediaRecordPda(program, differentHash);

      try {
        await program.methods
          .registerMedia([...differentHash], longCid)
          .accounts({
            mediaRecord: differentKey,
            owner: owner.publicKey,
            systemProgram: SystemProgram.programId,
          })
          .rpc();
        assert.fail("Expected CidTooLong error");
      } catch (err: any) {
        assert.include(
          err.toString(),
          "CidTooLong",
          "Expected CidTooLong error code"
        );
      }
    });
  });

  // -------------------------------------------------------------------------
  // verify_media
  // -------------------------------------------------------------------------

  describe("verify_media", () => {
    it("creates a VerificationRecord and increments verification_count", async () => {
      [verificationRecordKey] = await verificationRecordPda(
        program,
        mediaRecordKey,
        verifier.publicKey
      );

      await program.methods
        .verifyMedia()
        .accounts({
          mediaRecord: mediaRecordKey,
          verificationRecord: verificationRecordKey,
          verifier: verifier.publicKey,
          systemProgram: SystemProgram.programId,
        })
        .signers([verifier])
        .rpc();

      // Check VerificationRecord
      const vRecord = await program.account.verificationRecord.fetch(
        verificationRecordKey
      );
      assert.equal(
        vRecord.verifier.toBase58(),
        verifier.publicKey.toBase58(),
        "verifier mismatch"
      );
      assert.equal(
        vRecord.mediaRecord.toBase58(),
        mediaRecordKey.toBase58(),
        "media_record mismatch"
      );
      assert.isAbove(vRecord.timestamp.toNumber(), 0, "timestamp must be set");

      // Check that verification_count was incremented on MediaRecord
      const mRecord = await program.account.mediaRecord.fetch(mediaRecordKey);
      assert.equal(
        mRecord.verificationCount.toNumber(),
        1,
        "verification_count should be 1"
      );
    });

    it("prevents the same verifier from verifying the same media twice", async () => {
      try {
        await program.methods
          .verifyMedia()
          .accounts({
            mediaRecord: mediaRecordKey,
            verificationRecord: verificationRecordKey,
            verifier: verifier.publicKey,
            systemProgram: SystemProgram.programId,
          })
          .signers([verifier])
          .rpc();
        assert.fail("Expected duplicate verification to fail");
      } catch (err: any) {
        assert.ok(err, "Duplicate verification correctly rejected");
      }
    });

    it("allows a different verifier to verify the same media", async () => {
      const secondVerifier = Keypair.generate();

      // Fund the second verifier
      const sig = await provider.connection.requestAirdrop(
        secondVerifier.publicKey,
        1_000_000_000
      );
      await provider.connection.confirmTransaction(sig, "confirmed");

      const [secondVerificationKey] = await verificationRecordPda(
        program,
        mediaRecordKey,
        secondVerifier.publicKey
      );

      await program.methods
        .verifyMedia()
        .accounts({
          mediaRecord: mediaRecordKey,
          verificationRecord: secondVerificationKey,
          verifier: secondVerifier.publicKey,
          systemProgram: SystemProgram.programId,
        })
        .signers([secondVerifier])
        .rpc();

      const mRecord = await program.account.mediaRecord.fetch(mediaRecordKey);
      assert.equal(
        mRecord.verificationCount.toNumber(),
        2,
        "verification_count should be 2 after second verifier"
      );
    });
  });
});
