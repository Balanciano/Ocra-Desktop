import React from 'react'

export default function GroupsView({ scope }) {
  const {
    Empty,
    Field,
    Toggle,
    createGroup,
    groupBootstrapJoinCode,
    groupBootstrapStatus,
    groupDraft,
    groups,
    networkPaused,
    setGroupBootstrapJoinCode,
    setGroupDraft,
    setProfileGroup,
    submitPublicGroupJoinRequest,
  } = scope
  return <section className="page groups-page">
      <div className="page-heading">
        <div>
          <span>ENCRYPTED INTRODUCTIONS</span>
          <h1>Groups</h1>
          <p>
            Approved members share one encrypted multicast namespace and use
            quorum-signed, hash-chained commits for membership, route, key,
            naming, and deletion decisions. Public GPQG4 invitations let a
            stranger request admission without a prior contact; quorum approval
            is followed by a temporary post-quantum onion handoff.
          </p>
        </div>
      </div>
      <div className="group-create">
        <Field label="Group name">
          <input
            value={groupDraft.name}
            maxLength={64}
            onChange={(event) =>
              setGroupDraft((previous) => ({
                ...previous,
                name: event.target.value,
              }))
            }
            placeholder="Research team"
          />
        </Field>
        <Toggle
          checked={groupDraft.permanent}
          onChange={(value) =>
            setGroupDraft((previous) => ({ ...previous, permanent: value }))
          }
          label="Permanent encrypted group record"
        />
        <button
          className="primary"
          disabled={!groupDraft.name.trim()}
          onClick={() => void createGroup()}
        >
          Create group
        </button>
      </div>
      <div className="group-create">
        <Field label="Join with a GPQG4 invitation">
          <textarea
            value={groupBootstrapJoinCode}
            maxLength={16384}
            onChange={(event) => setGroupBootstrapJoinCode(event.target.value)}
            placeholder="GPQG4:…"
          />
        </Field>
        <p className="setting-note">
          The request is sealed with ML-KEM-768 and AES-256-GCM before it is
          NIP-59 gift wrapped for the group bootstrap identity. Your group key
          is delivered only after quorum approval through a short-lived
          authenticated hybrid post-quantum onion session.
        </p>
        <button
          className="primary"
          disabled={networkPaused || !groupBootstrapJoinCode.trim()}
          onClick={() => void submitPublicGroupJoinRequest()}
        >
          Request group admission
        </button>
      </div>
      {groupBootstrapStatus.detail && (
        <p className={`setting-note ${groupBootstrapStatus.state}`}>
          {groupBootstrapStatus.detail}
        </p>
      )}
      <div className="groups-grid">
        {groups.length ? (
          groups.map((group) => (
            <button className="group-card" key={group.id} onClick={() => setProfileGroup(group)}>
              <span className="avatar peer">
                {group.name[0]?.toUpperCase()}
              </span>
              <div>
                <strong>{group.name}</strong>
                <small>
                  {
                    (group.members || []).filter((member) => member.approved)
                      .length
                  }{' '}
                  approved · {(group.members || []).length} total
                </small>
                <p>
                  {group.bootstrapPending
                    ? 'Awaiting ownerless quorum admission'
                    : group.permanent
                      ? 'Permanent encrypted group'
                      : 'Ephemeral group record'}
                </p>
              </div>
            </button>
          ))
        ) : (
          <Empty
            icon="🫂"
            title="No groups"
            detail="Create a group or paste a GPQG4 invitation. Public requests can be approved by quorum without first saving the applicant as a contact."
          />
        )}
      </div>
    </section>
}
