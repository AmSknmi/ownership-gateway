;; ownership-gateway
;; ========================================
;; AUTHORITY CONFIGURATION
;; ========================================
(define-constant PROTOCOL_AUTHORITY tx-sender)

;; ========================================
;; ERROR DEFINITIONS
;; ========================================
(define-constant ERR_ENTITY_MISSING (err u301))
(define-constant ERR_ENTITY_COLLISION (err u302))
(define-constant ERR_TITLE_CONSTRAINT (err u303))
(define-constant ERR_WEIGHT_CONSTRAINT (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_ORIGIN_CONSTRAINT (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_ACCESS_REJECTED (err u308))
(define-constant ERR_AUTHENTICATION_FAIL (err u309))
(define-constant ERR_CUSTODIAN_INVALID (err u310))
(define-constant ERR_TRACKING_COLLISION (err u311))
(define-constant ERR_TRACKING_MISSING (err u312))

;; ========================================
;; SEQUENCE TRACKER
;; ========================================
(define-data-var entity-sequence uint u0)

;; ========================================
;; ENTITY REGISTRY MAP
;; ========================================
(define-map registry-vault
  { entity-id: uint }
  {
    entity-title: (string-ascii 64),
    custodian-principal: principal,
    weight-metric: uint,
    inception-block: uint,
    origin-identifier: (string-ascii 32),
    metadata-description: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; PERMISSION REGISTRY MAP
;; ========================================
(define-map permission-ledger
  { entity-id: uint, accessor-principal: principal }
  {
    access-enabled: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

;; ========================================
;; TRACKING REGISTRY MAP
;; ========================================
(define-map tracking-collection
  { accessor-principal: principal, entity-id: uint }
  {
    inclusion-block: uint,
    modification-block: uint
  }
)

;; ========================================
;; VALIDATION UTILITIES
;; ========================================
(define-private (verify-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (verify-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter verify-tag-format tags)) (len tags))
  )
)

(define-private (confirm-entity-presence (entity-id uint))
  (is-some (map-get? registry-vault { entity-id: entity-id }))
)

(define-private (confirm-custodianship (entity-id uint) (principal-addr principal))
  (match (map-get? registry-vault { entity-id: entity-id })
    vault-record (is-eq (get custodian-principal vault-record) principal-addr)
    false
  )
)

(define-private (verify-principal-validity (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

(define-private (confirm-access-rights (entity-id uint) (principal-addr principal))
  (match (map-get? permission-ledger { entity-id: entity-id, accessor-principal: principal-addr })
    permission-record (get access-enabled permission-record)
    false
  )
)

(define-private (confirm-tracking-status (entity-id uint) (principal-addr principal))
  (is-some (map-get? tracking-collection { accessor-principal: principal-addr, entity-id: entity-id }))
)

(define-private (retrieve-weight-metric (entity-id uint))
  (default-to u0 
    (get weight-metric 
      (map-get? registry-vault { entity-id: entity-id })
    )
  )
)

;; ========================================
;; ENTITY LIFECYCLE OPERATIONS
;; ========================================
(define-public (register-entity (title (string-ascii 64)) (weight uint) (origin (string-ascii 32)) 
                                (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entity-sequence) u1))
    )
    (asserts! (> (len title) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len title) u65) ERR_TITLE_CONSTRAINT)
    (asserts! (> weight u0) ERR_WEIGHT_CONSTRAINT)
    (asserts! (< weight u1000000000) ERR_WEIGHT_CONSTRAINT)
    (asserts! (> (len origin) u0) ERR_ORIGIN_CONSTRAINT)
    (asserts! (< (len origin) u33) ERR_ORIGIN_CONSTRAINT)
    (asserts! (> (len metadata) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len metadata) u129) ERR_TITLE_CONSTRAINT)
    (asserts! (verify-tag-collection tags) ERR_TITLE_CONSTRAINT)

    (map-insert registry-vault
      { entity-id: next-id }
      {
        entity-title: title,
        custodian-principal: tx-sender,
        weight-metric: weight,
        inception-block: block-height,
        origin-identifier: origin,
        metadata-description: metadata,
        classification-tags: tags
      }
    )

    (map-insert permission-ledger
      { entity-id: next-id, accessor-principal: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set entity-sequence next-id)
    (ok next-id)
  )
)

(define-public (modify-entity-attributes (entity-id uint) (title (string-ascii 64)) (weight uint) 
                                    (origin (string-ascii 32)) (metadata (string-ascii 128)) 
                                    (tags (list 10 (string-ascii 32))))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (is-eq (get custodian-principal vault-record) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len title) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len title) u65) ERR_TITLE_CONSTRAINT)
    (asserts! (> weight u0) ERR_WEIGHT_CONSTRAINT)
    (asserts! (< weight u1000000000) ERR_WEIGHT_CONSTRAINT)
    (asserts! (> (len origin) u0) ERR_ORIGIN_CONSTRAINT)
    (asserts! (< (len origin) u33) ERR_ORIGIN_CONSTRAINT)
    (asserts! (> (len metadata) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len metadata) u129) ERR_TITLE_CONSTRAINT)
    (asserts! (verify-tag-collection tags) ERR_TITLE_CONSTRAINT)

    (map-set registry-vault
      { entity-id: entity-id }
      (merge vault-record { 
        entity-title: title, 
        weight-metric: weight, 
        origin-identifier: origin, 
        metadata-description: metadata, 
        classification-tags: tags 
      })
    )
    (ok true)
  )
)

(define-public (purge-entity (entity-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (is-eq (get custodian-principal vault-record) tx-sender) ERR_PERMISSION_DENIED)

    (map-delete registry-vault { entity-id: entity-id })
    (ok true)
  )
)

;; ========================================
;; CUSTODIANSHIP OPERATIONS
;; ========================================
(define-public (migrate-custodianship (entity-id uint) (successor-principal principal))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-custodianship entity-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_AUTHENTICATION_FAIL)
    (asserts! (verify-principal-validity successor-principal) ERR_CUSTODIAN_INVALID)

    (map-set registry-vault
      { entity-id: entity-id }
      (merge vault-record { custodian-principal: successor-principal })
    )

    (map-set permission-ledger
      { entity-id: entity-id, accessor-principal: successor-principal }
      {
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (administrative-custodian-override (entity-id uint) (successor-principal principal) (rationale (string-ascii 64)))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_AUTHORITY) ERR_PERMISSION_DENIED)
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (verify-principal-validity successor-principal) ERR_CUSTODIAN_INVALID)
    (asserts! (> (len rationale) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len rationale) u65) ERR_TITLE_CONSTRAINT)
    (asserts! (not (is-eq successor-principal (get custodian-principal vault-record))) ERR_AUTHENTICATION_FAIL)

    (map-set registry-vault
      { entity-id: entity-id }
      (merge vault-record { custodian-principal: successor-principal })
    )

    (map-set permission-ledger
      { entity-id: entity-id, accessor-principal: successor-principal }
      {
        access-enabled: true,
        authorized-by: PROTOCOL_AUTHORITY,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS PERMISSION OPERATIONS
;; ========================================
(define-public (authorize-accessor (entity-id uint) (accessor principal))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-custodianship entity-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_AUTHENTICATION_FAIL)

    (map-set permission-ledger
      { entity-id: entity-id, accessor-principal: accessor }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (deauthorize-accessor (entity-id uint) (accessor principal))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
      (permission-record (unwrap! (map-get? permission-ledger { entity-id: entity-id, accessor-principal: accessor }) ERR_PERMISSION_DENIED))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-custodianship entity-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_AUTHENTICATION_FAIL)

    (map-delete permission-ledger { entity-id: entity-id, accessor-principal: accessor })
    (if (confirm-tracking-status entity-id accessor)
      (map-delete tracking-collection { accessor-principal: accessor, entity-id: entity-id })
      true
    )
    (ok true)
  )
)

(define-public (reset-all-permissions (entity-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-custodianship entity-id tx-sender) ERR_PERMISSION_DENIED)

    (map-set permission-ledger
      { entity-id: entity-id, accessor-principal: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; TRACKING COLLECTION OPERATIONS
;; ========================================
(define-public (enlist-entity-tracking (entity-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-access-rights entity-id tx-sender) ERR_ACCESS_REJECTED)
    (asserts! (not (confirm-tracking-status entity-id tx-sender)) ERR_TRACKING_COLLISION)

    (map-insert tracking-collection
      { accessor-principal: tx-sender, entity-id: entity-id }
      {
        inclusion-block: block-height,
        modification-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (delist-entity-tracking (entity-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-tracking-status entity-id tx-sender) ERR_TRACKING_MISSING)

    (map-delete tracking-collection { accessor-principal: tx-sender, entity-id: entity-id })
    (ok true)
  )
)

;; ========================================
;; CRYPTOGRAPHIC VERIFICATION OPERATIONS
;; ========================================
(define-public (execute-cryptographic-validation (entity-id uint) (verification-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
      (permission-record (unwrap! (map-get? permission-ledger { entity-id: entity-id, accessor-principal: tx-sender }) ERR_ACCESS_REJECTED))
      (computed-hash (+ entity-id block-height (get weight-metric vault-record)))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-access-rights entity-id tx-sender) ERR_ACCESS_REJECTED)
    (asserts! (> (len operation-label) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len operation-label) u33) ERR_TITLE_CONSTRAINT)
    (asserts! (> verification-code u0) ERR_AUTHENTICATION_FAIL)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_AUTHENTICATION_FAIL)

    (map-set permission-ledger
      { entity-id: entity-id, accessor-principal: tx-sender }
      (merge permission-record { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

;; ========================================
;; AUDIT TRAIL OPERATIONS
;; ========================================
(define-public (append-audit-record (entity-id uint) (audit-category (string-ascii 32)) (audit-details (string-ascii 96)))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-access-rights entity-id tx-sender) ERR_ACCESS_REJECTED)
    (asserts! (> (len audit-category) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len audit-category) u33) ERR_TITLE_CONSTRAINT)
    (asserts! (> (len audit-details) u0) ERR_TITLE_CONSTRAINT)
    (asserts! (< (len audit-details) u97) ERR_TITLE_CONSTRAINT)

    (map-set permission-ledger
      { entity-id: entity-id, accessor-principal: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION OPERATIONS
;; ========================================
(define-public (validate-entity-consistency (entity-id uint))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entity-id: entity-id }) ERR_ENTITY_MISSING))
      (custodian-permission (map-get? permission-ledger { entity-id: entity-id, accessor-principal: (get custodian-principal vault-record) }))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTITY_MISSING)
    (asserts! (confirm-custodianship entity-id tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some custodian-permission) ERR_ACCESS_REJECTED)
    (asserts! (and (> (len (get entity-title vault-record)) u0) (< (len (get entity-title vault-record)) u65)) ERR_TITLE_CONSTRAINT)
    (asserts! (and (> (get weight-metric vault-record) u0) (< (get weight-metric vault-record) u1000000000)) ERR_WEIGHT_CONSTRAINT)
    (asserts! (and (> (len (get origin-identifier vault-record)) u0) (< (len (get origin-identifier vault-record)) u33)) ERR_ORIGIN_CONSTRAINT)
    (asserts! (and (> (len (get metadata-description vault-record)) u0) (< (len (get metadata-description vault-record)) u129)) ERR_TITLE_CONSTRAINT)
    (asserts! (verify-tag-collection (get classification-tags vault-record)) ERR_TITLE_CONSTRAINT)

    (ok true)
  )
)

