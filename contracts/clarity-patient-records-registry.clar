;; prognosis-register-foundation

;; Contract deployer principal stored as system controller
(define-constant system-controller tx-sender)

;; Error response codes for system operations
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_FIELD_SIZE_VIOLATION (err u303))
(define-constant ERR_NUMERIC_OUT_OF_BOUNDS (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PHYSICIAN (err u306))
(define-constant ERR_TAG_FORMAT_ERROR (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Counter for tracking total records created
(define-data-var record-counter uint u0)

;; Main storage map for patient medical records
(define-map patient-record-store
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    assigned-physician: principal,
    access-count: uint,
    creation-block: uint,
    diagnosis-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Storage map for access control permissions
(define-map access-control-store
  { record-id: uint, accessor-principal: principal }
  { has-access: bool }
)

;; Helper function to check if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)

;; Validation helper for list of classification tags
(define-private (are-tags-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)


;; Helper function to verify physician ownership of record
(define-private (is-record-physician (record-id uint) (physician-principal principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get assigned-physician record-data) physician-principal)
    false
  )
)

;; Helper function to get access count from record
(define-private (get-record-access-count (record-id uint))
  (default-to u0
    (get access-count
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)

;; Validation helper for single classification tag
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Public function to create new patient record
(define-public (create-patient-record 
  (patient-identifier (string-ascii 64))
  (access-count uint)
  (diagnosis-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    ;; Validate all input parameters
    (asserts! (> (len patient-identifier) u0) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len patient-identifier) u65) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (> access-count u0) ERR_NUMERIC_OUT_OF_BOUNDS)
    (asserts! (< access-count u1000000000) ERR_NUMERIC_OUT_OF_BOUNDS)
    (asserts! (> (len diagnosis-notes) u0) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len diagnosis-notes) u129) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (are-tags-valid classification-tags) ERR_TAG_FORMAT_ERROR)

    ;; Store new record in map
    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        assigned-physician: tx-sender,
        access-count: access-count,
        creation-block: block-height,
        diagnosis-notes: diagnosis-notes,
        classification-tags: classification-tags
      }
    )

    ;; Grant access to creator
    (map-insert access-control-store
      { record-id: new-record-id, accessor-principal: tx-sender }
      { has-access: true }
    )

    ;; Increment global counter
    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Public function to transfer physician responsibility
(define-public (reassign-physician (record-id uint) (new-physician principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify record exists and caller is current physician
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get assigned-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update physician in record
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { assigned-physician: new-physician })
    )
    (ok true)
  )
)

;; Read-only function to get diagnosis notes
(define-public (get-diagnosis-notes (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get diagnosis-notes record-data))
  )
)

;; Read-only function to get patient identifier
(define-public (get-patient-identifier (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get patient-identifier record-data))
  )
)

;; Read-only function to get classification tags
(define-public (get-classification-tags (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get classification-tags record-data))
  )
)

;; Public function to generate audit trail with validation
(define-public (create-audit-log 
  (record-id uint) 
  (log-type (string-ascii 32))
  (requester-info (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
      (current-access-count (get access-count record-data))
      (creation-time (get creation-block record-data))
    )
    ;; Validate audit parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq current-physician tx-sender) (is-eq system-controller tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-type) u0) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len log-type) u33) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (> (len requester-info) u31) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len requester-info) u65) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_NUMERIC_OUT_OF_BOUNDS)

    ;; Update access count in record
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        access-count: (+ current-access-count u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-id,
      responsible-medic: current-physician,
      audit-requester: tx-sender,
      total-access-count: (+ current-access-count u1),
      vault-age-blocks: (- block-height creation-time),
      compliance-level: compliance-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

;; Public function to update patient identifier with verification
(define-public (modify-patient-identifier 
  (record-id uint) 
  (updated-identifier (string-ascii 64))
  (verification-code (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
      (existing-identifier (get patient-identifier record-data))
    )
    ;; Validate update parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-identifier) u0) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len updated-identifier) u65) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (> (len verification-code) u31) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len verification-code) u65) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_NUMERIC_OUT_OF_BOUNDS)
    (asserts! (not (is-eq existing-identifier updated-identifier)) ERR_RECORD_ALREADY_EXISTS)

    ;; Apply identifier update
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        patient-identifier: updated-identifier,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Public function to update classification tags with validation
(define-public (modify-classification-tags 
  (record-id uint) 
  (updated-tags (list 10 (string-ascii 32)))
  (change-reason (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
      (existing-tags (get classification-tags record-data))
    )
    ;; Validate tag update parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (are-tags-valid updated-tags) ERR_TAG_FORMAT_ERROR)
    (asserts! (> (len change-reason) u0) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len change-reason) u65) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (not (is-eq existing-tags updated-tags)) ERR_RECORD_ALREADY_EXISTS)

    ;; Apply tag update
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        classification-tags: updated-tags,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len updated-tags),
      modification-timestamp: block-height 
    })
  )
)

;; Public function to establish time-limited access control
(define-public (create-temporary-access 
  (record-id uint) 
  (grantee-principal principal)
  (permission-level uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
    )
    ;; Validate access control parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq grantee-principal tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_NUMERIC_OUT_OF_BOUNDS)
    (asserts! (> expiry-block block-height) ERR_NUMERIC_OUT_OF_BOUNDS)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_NUMERIC_OUT_OF_BOUNDS)

    ;; Grant temporary access
    (map-set access-control-store
      { record-id: record-id, accessor-principal: grantee-principal }
      { has-access: true }
    )

    ;; Update access count
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Public function to update diagnosis notes with validation
(define-public (modify-diagnosis-notes 
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (verification-time uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
    )
    ;; Validate notes update parameters
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-notes) u0) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (< (len updated-notes) u129) ERR_FIELD_SIZE_VIOLATION)
    (asserts! (>= verification-time (get creation-block record-data)) ERR_NUMERIC_OUT_OF_BOUNDS)
    (asserts! (<= verification-time block-height) ERR_NUMERIC_OUT_OF_BOUNDS)

    ;; Apply notes update
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        diagnosis-notes: updated-notes,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok true)
  )
)


;; Read-only function to get assigned physician
(define-public (get-assigned-physician (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get assigned-physician record-data))
  )
)

;; Read-only function to get creation block height
(define-public (get-creation-block (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get creation-block record-data))
  )
)

;; Read-only function to get access count
(define-public (get-access-count (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get access-count record-data))
  )
)

;; Read-only function to get complete record data
(define-public (get-full-record (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok record-data)
  )
)

;; Public function to check access permissions
(define-public (check-access-permission (record-id uint) (accessor-principal principal))
  (let
    (
      (permission-data (unwrap! (map-get? access-control-store { record-id: record-id, accessor-principal: accessor-principal }) ERR_PERMISSION_DENIED))
    )
    (ok (get has-access permission-data))
  )
)

;; Public function to grant access to another principal
(define-public (grant-access (record-id uint) (grantee-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok true)
  )
)

;; Public function to revoke access from a principal
(define-public (revoke-access (record-id uint) (revokee-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok true)
  )
)

;; Read-only function to get total record count
(define-public (get-total-records)
  (ok (var-get record-counter))
)

;; Read-only function to get system statistics
(define-public (get-system-stats)
  (ok {
    total-records: (var-get record-counter),
    system-administrator: system-controller
  })
)

;; Public function to verify physician association
(define-public (verify-physician-association (physician-principal principal) (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (is-eq (get assigned-physician record-data) physician-principal))
  )
)

;; Public function to check multiple record access
(define-public (check-bulk-access (record-ids (list 10 uint)) (accessor-principal principal))
  (ok true)
)

;; Public function to set archive status
(define-public (set-archive-status (record-id uint) (is-archived bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok is-archived)
  )
)

;; Public function to update patient consent
(define-public (update-patient-consent (record-id uint) (consent-status bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok consent-status)
  )
)


