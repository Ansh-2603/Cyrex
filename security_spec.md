# Cyrex Security Specification (Payload-First TDD)

## 1. Data Invariants
1. Every document across `engagements`, `findings`, `reconScans`, `activityLogs`, `savedPayloads`, and `reports` MUST have `ownerId == request.auth.uid` on create, read, list, update, and delete.
2. Write operations require a verified email token (`request.auth.token.email_verified == true`).
3. Every `finding`, `reconScan`, and `report` MUST reference an existing `engagementId` owned by `request.auth.uid` on create.
4. `createdAt` and `ownerId` (and `engagementId` on child collections) are immutable after creation.
5. `createdAt` on create and `updatedAt` on create/update must equal `request.time`.
6. Once an engagement reaches `status == 'Completed'`, further updates are blocked (terminal state lock).
7. `activityLogs` and `reconScans` and `reports` are append-only (no client updates allowed).
8. No ghost/shadow fields permitted on create or update (`hasOnly` enforced).
9. Every string field enforces strict `.size()` bounds and every array (`highlights`) enforces `.size() <= 15` and first-element string check.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Identity Spoofing on Engagement**: `{ ownerId: "other-uid", ... }` -> DENIED (`ownerId == request.auth.uid`).
2. **Ghost Field Shadow Write**: `{ projectName: "Acme", ..., isAdmin: true }` -> DENIED (`keys().hasOnly(...)`).
3. **Unverified Email Write**: Token with `email_verified: false` creating an engagement -> DENIED (`isVerified()`).
4. **Client-Forged Timestamp**: `{ createdAt: "2020-01-01T00:00:00Z" }` -> DENIED (`createdAt == request.time`).
5. **Orphan Finding**: Creating `/findings/f1` with non-existent `engagementId: "missing"` -> DENIED (`isOwnedEngagement`).
6. **Cross-Tenant Finding**: Creating `/findings/f2` referencing another user's `engagementId` -> DENIED (`engagement.ownerId == request.auth.uid`).
7. **Mutating Completed Engagement**: Updating `targetScope` when existing `status == 'Completed'` -> DENIED (terminal lock).
8. **ID Poisoning**: Creating `/engagements/` with a 1500-char ID or invalid characters (`../evil`) -> DENIED (`isValidId`).
9. **Value Poisoning on Update**: Updating `cvssScore` to `99` or `"high"` -> DENIED (`isValidFinding`).
10. **Array Bomb on ReconScan**: Submitting `highlights` with 50 items or non-string first element -> DENIED (`size() <= 15`).
11. **Mutating Immutable Audit Log**: Calling `update` on `/activityLogs/log1` -> DENIED (`allow update: if false`).
12. **Blanket List Query**: Listing `/engagements` without `where('ownerId', '==', uid)` -> DENIED (`existing().ownerId == request.auth.uid`).
