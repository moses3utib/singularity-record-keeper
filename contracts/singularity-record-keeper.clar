;; singularity-record-keeper
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_DUPLICATE (err u302))
(define-constant ERR_INVALID_ENTRY_ID (err u303))
(define-constant ERR_VALUE_EXCEEDS_BOUNDS (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_SOURCE_DATA_INVALID (err u306))
(define-constant ERR_OPERATION_RESTRICTED (err u307))
(define-constant ERR_NO_ACCESS_RIGHTS (err u308))
(define-constant ERR_AUTH_TOKEN_INVALID (err u309))
(define-constant ERR_ADDRESS_CHECK_FAILED (err u310))
(define-constant ERR_ENTRY_IN_WATCHLIST (err u311))
(define-constant ERR_ENTRY_NOT_IN_WATCHLIST (err u312))

(define-constant CONTRACT_AUTHORITY tx-sender)

(define-data-var entry-sequence-number uint u0)

(define-map primary-ledger-storage
  { entry-id: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    mass-value-grams: uint,
    creation-block-number: uint,
    source-location: (string-ascii 32),
    metadata-description: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

(define-map custodian-watchlist-map
  { custodian-addr: principal, entry-id: uint }
  {
    watchlist-add-time: uint,
    watchlist-update-time: uint
  }
)

(define-map entry-permission-map
  { entry-id: uint, requester-addr: principal }
  {
    is-access-granted: bool,
    granted-by-principal: principal,
    grant-block-timestamp: uint
  }
)

(define-private (does-entry-exist? (id uint))
  (is-some (map-get? primary-ledger-storage { entry-id: id }))
)

(define-private (is-custodian-authorized? (id uint) (addr principal))
  (match (map-get? primary-ledger-storage { entry-id: id })
    entry-data (is-eq (get custodian-address entry-data) addr)
    false
  )
)

(define-private (is-principal-valid? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (has-access-permission? (id uint) (addr principal))
  (match (map-get? entry-permission-map { entry-id: id, requester-addr: addr })
    perm-data (get is-access-granted perm-data)
    false
  )
)

(define-private (is-entry-watched? (id uint) (addr principal))
  (is-some (map-get? custodian-watchlist-map { custodian-addr: addr, entry-id: id }))
)

(define-private (get-entry-mass-value (id uint))
  (default-to u0 
    (get mass-value-grams 
      (map-get? primary-ledger-storage { entry-id: id })
    )
  )
)

(define-private (is-tag-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (are-all-tags-valid (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter is-tag-valid tag-collection)) (len tag-collection))
  )
)

(define-public (create-new-entry (label (string-ascii 64)) (mass uint) (location (string-ascii 32)) 
                                  (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-sequence-number) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len label) u65) ERR_INVALID_ENTRY_ID)
    (asserts! (> mass u0) ERR_VALUE_EXCEEDS_BOUNDS)
    (asserts! (< mass u1000000000) ERR_VALUE_EXCEEDS_BOUNDS)
    (asserts! (> (len location) u0) ERR_SOURCE_DATA_INVALID)
    (asserts! (< (len location) u33) ERR_SOURCE_DATA_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len description) u129) ERR_INVALID_ENTRY_ID)
    (asserts! (are-all-tags-valid tags) ERR_INVALID_ENTRY_ID)

    (map-insert primary-ledger-storage
      { entry-id: new-entry-id }
      {
        entry-label: label,
        custodian-address: tx-sender,
        mass-value-grams: mass,
        creation-block-number: block-height,
        source-location: location,
        metadata-description: description,
        classification-tags: tags
      }
    )

    (map-insert entry-permission-map
      { entry-id: new-entry-id, requester-addr: tx-sender }
      { 
        is-access-granted: true,
        granted-by-principal: tx-sender,
        grant-block-timestamp: block-height
      }
    )

    (var-set entry-sequence-number new-entry-id)
    (ok new-entry-id)
  )
)

(define-public (add-to-watchlist (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (has-access-permission? id tx-sender) ERR_NO_ACCESS_RIGHTS)
    (asserts! (not (is-entry-watched? id tx-sender)) ERR_ENTRY_IN_WATCHLIST)

    (map-insert custodian-watchlist-map
      { custodian-addr: tx-sender, entry-id: id }
      {
        watchlist-add-time: block-height,
        watchlist-update-time: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-watchlist (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-watched? id tx-sender) ERR_ENTRY_NOT_IN_WATCHLIST)

    (map-delete custodian-watchlist-map { custodian-addr: tx-sender, entry-id: id })
    (ok true)
  )
)

(define-read-only (check-watchlist-status (id uint))
  (ok (is-entry-watched? id tx-sender))
)

(define-public (authorize-access (id uint) (target-addr principal))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized? id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-addr tx-sender)) ERR_AUTH_TOKEN_INVALID)

    (map-set entry-permission-map
      { entry-id: id, requester-addr: target-addr }
      { 
        is-access-granted: true,
        granted-by-principal: tx-sender,
        grant-block-timestamp: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access (id uint) (target-addr principal))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? entry-permission-map { entry-id: id, requester-addr: target-addr }) ERR_PERMISSION_DENIED))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized? id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-addr tx-sender)) ERR_AUTH_TOKEN_INVALID)

    (map-delete entry-permission-map { entry-id: id, requester-addr: target-addr })

    (if (is-entry-watched? id target-addr)
      (map-delete custodian-watchlist-map { custodian-addr: target-addr, entry-id: id })
      true
    )
    (ok true)
  )
)

(define-read-only (check-permission-status (id uint) (target-addr principal))
  (ok (has-access-permission? id target-addr))
)

(define-public (reassign-custodian (id uint) (new-custodian principal))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized? id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_AUTH_TOKEN_INVALID)
    (asserts! (is-principal-valid? new-custodian) ERR_ADDRESS_CHECK_FAILED)

    (map-set primary-ledger-storage
      { entry-id: id }
      (merge entry-data { custodian-address: new-custodian })
    )

    (map-set entry-permission-map
      { entry-id: id, requester-addr: new-custodian }
      {
        is-access-granted: true,
        granted-by-principal: tx-sender,
        grant-block-timestamp: block-height
      }
    )
    (ok true)
  )
)

(define-public (modify-entry-data (id uint) (new-label (string-ascii 64)) (new-mass uint) 
                                   (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                   (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-label) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len new-label) u65) ERR_INVALID_ENTRY_ID)
    (asserts! (> new-mass u0) ERR_VALUE_EXCEEDS_BOUNDS)
    (asserts! (< new-mass u1000000000) ERR_VALUE_EXCEEDS_BOUNDS)
    (asserts! (> (len new-location) u0) ERR_SOURCE_DATA_INVALID)
    (asserts! (< (len new-location) u33) ERR_SOURCE_DATA_INVALID)
    (asserts! (> (len new-description) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len new-description) u129) ERR_INVALID_ENTRY_ID)
    (asserts! (are-all-tags-valid new-tags) ERR_INVALID_ENTRY_ID)

    (map-set primary-ledger-storage
      { entry-id: id }
      (merge entry-data { 
        entry-label: new-label, 
        mass-value-grams: new-mass, 
        source-location: new-location, 
        metadata-description: new-description, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (delete-entry (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_PERMISSION_DENIED)

    (map-delete primary-ledger-storage { entry-id: id })
    (ok true)
  )
)

(define-public (perform-layered-verification (id uint) (auth-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? entry-permission-map { entry-id: id, requester-addr: tx-sender }) ERR_NO_ACCESS_RIGHTS))
      (computed-hash (+ id block-height (get mass-value-grams entry-data)))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (has-access-permission? id tx-sender) ERR_NO_ACCESS_RIGHTS)
    (asserts! (> (len operation-type) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len operation-type) u33) ERR_INVALID_ENTRY_ID)
    (asserts! (> auth-code u0) ERR_AUTH_TOKEN_INVALID)

    (asserts! (is-eq (mod computed-hash u1000) (mod auth-code u1000)) ERR_AUTH_TOKEN_INVALID)

    (map-set entry-permission-map
      { entry-id: id, requester-addr: tx-sender }
      (merge perm-data { grant-block-timestamp: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (record-audit-event (id uint) (event-type (string-ascii 32)) (event-notes (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (has-access-permission? id tx-sender) ERR_NO_ACCESS_RIGHTS)
    (asserts! (> (len event-type) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len event-type) u33) ERR_INVALID_ENTRY_ID)
    (asserts! (> (len event-notes) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len event-notes) u97) ERR_INVALID_ENTRY_ID)

    (map-set entry-permission-map
      { entry-id: id, requester-addr: tx-sender }
      { 
        is-access-granted: true,
        granted-by-principal: tx-sender,
        grant-block-timestamp: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-entry-integrity (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
      (custodian-perm (map-get? entry-permission-map { entry-id: id, requester-addr: (get custodian-address entry-data) }))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized? id tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some custodian-perm) ERR_NO_ACCESS_RIGHTS)
    (asserts! (and (> (len (get entry-label entry-data)) u0) (< (len (get entry-label entry-data)) u65)) ERR_INVALID_ENTRY_ID)
    (asserts! (and (> (get mass-value-grams entry-data) u0) (< (get mass-value-grams entry-data) u1000000000)) ERR_VALUE_EXCEEDS_BOUNDS)
    (asserts! (and (> (len (get source-location entry-data)) u0) (< (len (get source-location entry-data)) u33)) ERR_SOURCE_DATA_INVALID)
    (asserts! (and (> (len (get metadata-description entry-data)) u0) (< (len (get metadata-description entry-data)) u129)) ERR_INVALID_ENTRY_ID)
    (asserts! (are-all-tags-valid (get classification-tags entry-data)) ERR_INVALID_ENTRY_ID)

    (ok true)
  )
)

(define-public (execute-emergency-transfer (id uint) (emergency-custodian principal) (transfer-reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_AUTHORITY) ERR_PERMISSION_DENIED)
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-principal-valid? emergency-custodian) ERR_ADDRESS_CHECK_FAILED)
    (asserts! (> (len transfer-reason) u0) ERR_INVALID_ENTRY_ID)
    (asserts! (< (len transfer-reason) u65) ERR_INVALID_ENTRY_ID)
    (asserts! (not (is-eq emergency-custodian (get custodian-address entry-data))) ERR_AUTH_TOKEN_INVALID)

    (map-set primary-ledger-storage
      { entry-id: id }
      (merge entry-data { custodian-address: emergency-custodian })
    )

    (map-set entry-permission-map
      { entry-id: id, requester-addr: emergency-custodian }
      {
        is-access-granted: true,
        granted-by-principal: CONTRACT_AUTHORITY,
        grant-block-timestamp: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-all-permissions (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? primary-ledger-storage { entry-id: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist? id) ERR_ENTRY_MISSING)
    (asserts! (is-custodian-authorized? id tx-sender) ERR_PERMISSION_DENIED)

    (map-set entry-permission-map
      { entry-id: id, requester-addr: tx-sender }
      { 
        is-access-granted: true,
        granted-by-principal: tx-sender,
        grant-block-timestamp: block-height
      }
    )
    (ok true)
  )
)

