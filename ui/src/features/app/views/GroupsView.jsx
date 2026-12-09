import React, { useState } from 'react'
import NavIcon from '../../../visuals/NavIcon.jsx'
import { maximumGroupInviteInput } from '../../../../../electron/groupInviteLink.mjs'

export default function GroupsView({ scope }) {
  const {
    Empty, Field, Modal, Toggle, createGroup, groupBootstrapJoinCode, groupBootstrapStatus,
    groupDraft, groups, networkPaused, openGroupProfile, openSettings, setGroupBootstrapJoinCode,
    setGroupDraft, submitPublicGroupJoinRequest, toast
  } = scope
  const [creating, setCreating] = useState(false)
  const [saving, setSaving] = useState(false)
  const [joining, setJoining] = useState(false)
  const showJoin = joining || Boolean(groupBootstrapJoinCode)
  const joinStatus = groupBootstrapStatus.groupId ? null : groupBootstrapStatus

  async function create(event) {
    event.preventDefault()
    if (saving || !groupDraft.name.trim()) return
    setSaving(true)
    try {
      const group = await createGroup()
      setCreating(false)
      openGroupProfile(group, 'invite')
    } catch (error) {
      toast(error.message, 'danger')
    } finally {
      setSaving(false)
    }
  }

  return <section className="page contacts-page groups-page">
    <div className="page-heading">
      <div>
        <h1>Groups</h1>
        <p>Chat, call, and share files with approved members.</p>
      </div>
      <div className="group-page-actions">
        <button type="button" onClick={() => {
          if (showJoin) setGroupBootstrapJoinCode('')
          setJoining(!showJoin)
        }} aria-expanded={showJoin} aria-controls="group-join-panel">Join a group</button>
        <button type="button" className="primary" onClick={() => setCreating(true)}>Create group</button>
      </div>
    </div>

    {showJoin && <form className="contact-tools group-join" id="group-join-panel" onSubmit={event => {
      event.preventDefault()
      if (!networkPaused && groupBootstrapJoinCode.trim() && joinStatus?.state !== 'testing') void submitPublicGroupJoinRequest()
    }}>
      <Field label="Group invite link">
        <textarea
          value={groupBootstrapJoinCode}
          maxLength={maximumGroupInviteInput}
          onChange={event => setGroupBootstrapJoinCode(event.target.value)}
          placeholder="Paste an Ocra invite link or GPQG4 code"
        />
      </Field>
      <div className="button-row">
        <button type="button" onClick={() => void window.gpq.readText()
          .then(value => setGroupBootstrapJoinCode(value.slice(0, maximumGroupInviteInput)))
          .catch(error => toast(error.message, 'danger'))}>Paste invite</button>
        <button type="submit" className="primary"
          disabled={networkPaused || joinStatus?.state === 'testing' || !groupBootstrapJoinCode.trim()}>Request to join</button>
        {networkPaused && <button type="button" onClick={() => openSettings()}>Enable networking</button>}
      </div>
      <p className="setting-note">The group must approve your request before you can enter.</p>
    </form>}
    {joinStatus?.detail && <p className={`setting-note ${joinStatus.state}`} role="status">{joinStatus.detail}</p>}

    <div className="contacts-grid">
      {groups.length ? groups.map(group => {
        const count = (group.members || []).filter(member => member.approved).length
        return <div className="group-list-card" key={group.id}>
          <button type="button" id={`group-card-${group.id}`} className="contact-card group-card" onClick={() => openGroupProfile(group)}>
            <span className="avatar peer">{group.name[0]?.toUpperCase()}</span>
            <div>
              <strong>{group.name}</strong>
              <small>{count} {count === 1 ? 'member' : 'members'}</small>
              <p>{group.bootstrapPending ? 'Approval pending' : group.permanent ? 'Permanent group' : 'Ephemeral group'}</p>
            </div>
          </button>
          <div className="group-card-actions">
            <button type="button" className="icon-button group-card-action" title="Invites"
              aria-label={`Invites for ${group.name}`} onClick={() => openGroupProfile(group, 'invite')}><NavIcon name="links" /></button>
            <button type="button" className="icon-button group-card-action" title="Group settings"
              aria-label={`Settings for ${group.name}`} onClick={() => openGroupProfile(group, 'settings')}><NavIcon name="settings" /></button>
          </div>
        </div>
      }) : <Empty icon="groups" title="No groups yet" detail="Create a group or join with an invite link." />}
    </div>

    {creating && <Modal title="Create group" onClose={saving ? undefined : () => setCreating(false)} className="group-dialog">
      <form className="group-create-form" onSubmit={create}>
        <Field label="Group name">
          <input value={groupDraft.name} maxLength={64} placeholder="For example, Weekend games"
            onChange={event => setGroupDraft(previous => ({ ...previous, name: event.target.value }))} />
        </Field>
        <details className="group-advanced">
          <summary>Group options</summary>
          <Toggle checked={groupDraft.permanent}
            onChange={value => setGroupDraft(previous => ({ ...previous, permanent: value }))}
            label="Permanent group record" />
        </details>
        <div className="button-row">
          <button type="button" disabled={saving} onClick={() => setCreating(false)}>Cancel</button>
          <button type="submit" className="primary" disabled={saving || !groupDraft.name.trim()}>
            {saving ? 'Creating…' : 'Create and invite'}
          </button>
        </div>
      </form>
    </Modal>}
  </section>
}
