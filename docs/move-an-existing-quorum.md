# Move an existing quorum to enclave signers

Replace one signer at a time using the platform's existing **Modify quorum**
operation. Each replacement starts with empty storage. CloudSign does not
support migrating an existing signer's database into an enclave.

1. [Provision and approve a new enclave signer](cloudsign-nitro.md) with
   its own KMS key and PostgreSQL server. Confirm the device is enabled
   and ready. Keep the old signer available until the change finishes.
2. Modify the existing quorum. Replace just the selected old signer with
   the new device and keep the required signing threshold. Wait for the
   reshare and the quorum change to finish. In Sepior mode a restructure
   copies the key to a new key ID. Record the replacement key IDs and
   update the applications or wallet integrations that refer to them.
3. Verify the updated membership and threshold. With the old signer out
   of the signing path, sign a test message with each affected key and
   verify against the original public key. Confirm the new signer took
   part. Resolve failures before proceeding.
4. **Decommissioning is required.** Once the replaced signer has no
   remaining quorum workloads, stop and decommission it.
   Destroy its metadata and share databases and
   every backup that retains those shares, including snapshots, replicas,
   dumps and point-in-time recovery data. Record what was destroyed and
   when. Repeat the process for the next signer only after verifying
   this replacement.

The Sepior restructure leaves the old shares in place. Enough retained
old shares can still reconstruct the key. The move provides no enclave
protection for the key until the replaced signers' old shares and all
their backups have been destroyed. If retention rules prevent destruction,
the move remains incomplete.
