---
type: Specification
---

# Admission of a storage route

An operator supplies one immutable private route table per process and
independently supplies each store identity and protection key. Roots name
separate roles. Stream identifiers are unique within this deployment.
An endpoint must have three distinct usable broker addresses and an
absolute credential directory. A missing, duplicate or invalid route
must stop the operation before it opens a writer.

The proposed provider admits fresh initialization only through an
explicit provisioning call. Serving and recovery require retained,
authenticated identity. A failed initialization may leave a partially
created stream. Reconcile it independently. Do not initialize on retry.
Withdrawal stops admission. A new process must verify the original pins.

The model abstracts the authenticated quorum and the GNAP and protected
policy readers. It does not check the credentials on disk, prove
application-level grants or establish availability. A lost reply can
follow a durable creation. The identity comparison is an independent
observation. Deployment must prevent concurrent changes to the route
file or stale owners during reassignment.
