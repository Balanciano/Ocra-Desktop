import { useCallback } from 'react'

export function useDirectMailbox(scope) {
  const {
    applyMailboxEvents,
    contactDisplay,
    contacts,
    directMailboxDraft,
    directMailboxMessages,
    eraseMailboxFilesRemovedByEvents,
    groups,
    identity,
    localContactCard,
    mailboxSyncingContactsRef,
    networkModeOf,
    prefs,
    profileGroup,
    sanitizeChatText,
    setContacts,
    setDirectMailboxDraft,
    setDirectMailboxMessages,
    setDirectMailboxStatus,
    setGroupMailboxMessages,
    setGroups,
    setProfileGroup,
    toast,
    uuid,
  } = scope
const applyDirectMailboxSystemEvents = useCallback(
    async (contact, incoming) => {
      const visible = [];
      const sendSystemEvent = async (event) => {
        if (!identity?.fingerprint || networkModeOf(prefs) === 'paused')
          throw new Error(
            'The authenticated direct mailbox is unavailable while networking is paused',
          );
        const transports =
          networkModeOf(prefs) === 'tor'
            ? ['nostr']
            : (prefs.nostrRelays || []).length
              ? ['nostr', 'dht']
              : ['dht'];
        if (networkModeOf(prefs) === 'tor' && !(prefs.nostrRelays || []).length)
          throw new Error(
            'Tor mailbox delivery needs at least one Nostr relay configured in Settings',
          );
        return await window.gpq.publishDirectMailbox({
          localFingerprint: identity.fingerprint,
          targetFingerprint: contact.fingerprint,
          relays: prefs.nostrRelays || [],
          transports,
          event,
        });
      };
      for (const event of Array.isArray(incoming) ? incoming : []) {
        if (event.kind === 'group_routes_ack') {
          const existing = groups.find(
            (item) =>
              item.id === event.groupId &&
              item.ownerFingerprint === identity?.fingerprint,
          );
          if (
            !existing ||
            event.bundleId !== existing.mailboxRouteBundleId ||
            Number(event.routeVersion || 0) !==
              Number(existing.mailboxRouteVersion || 1) ||
            Number(event.keyVersion || 0) !==
              Number(existing.mailboxKeyVersion || 1) ||
            !(existing.routePendingFingerprints || []).includes(
              contact.fingerprint,
            )
          )
            continue;
          const pending = (existing.routePendingFingerprints || []).filter(
            (value) => value !== contact.fingerprint,
          );
          const updated = await window.gpq.saveGroup({
            ...existing,
            routePendingFingerprints: pending,
            mailboxRouteBundleId: pending.length
              ? existing.mailboxRouteBundleId
              : '',
            routeLastPublishedAt: pending.length
              ? existing.routeLastPublishedAt
              : '',
          });
          setGroups((previous) => [
            ...previous.filter((item) => item.id !== updated.id),
            updated,
          ]);
          if (profileGroup?.id === updated.id) setProfileGroup(updated);
          toast(
            pending.length
              ? `${contactDisplay(contact)} acknowledged ${updated.name} route bundle v${updated.mailboxRouteVersion}; ${pending.length} member(s) remain`
              : `${updated.name} route bundle v${updated.mailboxRouteVersion} is acknowledged by every approved member`,
            'success',
          );
          continue;
        }
        if (event.kind === 'group_routes') {
          const existing = groups.find((item) => item.id === event.groupId);
          if (
            !existing ||
            existing.ownerFingerprint !== contact.fingerprint ||
            !identity?.fingerprint ||
            Number(event.keyVersion || 0) !==
              Number(existing.mailboxKeyVersion || 1)
          )
            continue;
          const incomingVersion = Number(event.routeVersion || 0);
          const currentVersion = Number(existing.mailboxRouteVersion || 1);
          const routeFingerprints = new Set(
            (event.members || []).map((member) => member.fingerprint),
          );
          if (
            !routeFingerprints.has(identity.fingerprint) ||
            !routeFingerprints.has(existing.ownerFingerprint) ||
            incomingVersion < currentVersion
          )
            continue;
          let updated = existing;
          if (
            incomingVersion > currentVersion ||
            event.bundleId !== existing.mailboxRouteBundleId
          ) {
            const prior = new Map(
              (existing.members || []).map((member) => [
                member.fingerprint,
                member,
              ]),
            );
            const members = (event.members || []).map((member) => ({
              ...(prior.get(member.fingerprint) || {}),
              fingerprint: member.fingerprint,
              approved: true,
              mailboxNostrPubkey: member.mailboxNostrPubkey,
              mailboxMagnetDht: member.mailboxMagnetDht,
              addedAt:
                prior.get(member.fingerprint)?.addedAt ||
                new Date().toISOString(),
            }));
            updated = await window.gpq.saveGroup({
              ...existing,
              members,
              mailboxRouteVersion: incomingVersion,
              mailboxRouteBundleId: event.bundleId,
              routePendingFingerprints: [],
              routeLastPublishedAt: new Date().toISOString(),
            });
            setGroups((previous) => [
              ...previous.filter((item) => item.id !== updated.id),
              updated,
            ]);
            if (profileGroup?.id === updated.id) setProfileGroup(updated);
          }
          try {
            await sendSystemEvent({
              kind: 'group_routes_ack',
              groupId: existing.id,
              keyVersion: Number(existing.mailboxKeyVersion || 1),
              routeVersion: incomingVersion,
              bundleId: event.bundleId,
              expiresSeconds: 86400,
            });
          } catch (error) {
            toast(
              `The group routes are active, but their acknowledgement remains pending: ${error.message}`,
              'danger',
            );
          }
          continue;
        }
        if (event.kind === 'group_key_ack') {
          const existing = groups.find(
            (item) =>
              item.id === event.groupId &&
              item.ownerFingerprint === identity?.fingerprint,
          );
          if (
            !existing ||
            Number(event.keyVersion || 0) !==
              Number(existing.mailboxKeyVersion || 1) ||
            !(existing.rotationPendingFingerprints || []).includes(
              contact.fingerprint,
            )
          )
            continue;
          const pending = (existing.rotationPendingFingerprints || []).filter(
            (value) => value !== contact.fingerprint,
          );
          const updated = await window.gpq.saveGroup({
            ...existing,
            rotationPendingFingerprints: pending,
            mailboxRotationId: pending.length ? existing.mailboxRotationId : '',
            rotationLastPublishedAt: pending.length
              ? existing.rotationLastPublishedAt
              : '',
          });
          setGroups((previous) => [
            ...previous.filter((item) => item.id !== updated.id),
            updated,
          ]);
          if (profileGroup?.id === updated.id) setProfileGroup(updated);
          toast(
            pending.length
              ? `${contactDisplay(contact)} acknowledged ${updated.name} key v${updated.mailboxKeyVersion}; ${pending.length} member(s) remain`
              : `${updated.name} key v${updated.mailboxKeyVersion} is acknowledged by every retained member`,
            'success',
          );
          continue;
        }
        if (event.kind === 'group_removed') {
          const existing = groups.find((item) => item.id === event.groupId);
          if (
            !existing ||
            existing.ownerFingerprint !== contact.fingerprint ||
            Number(event.keyVersion || 0) <=
              Number(existing.mailboxKeyVersion || 1)
          )
            continue;
          await window.gpq.deleteGroup(existing.id);
          setGroups((previous) =>
            previous.filter((item) => item.id !== existing.id),
          );
          if (profileGroup?.id === existing.id) setProfileGroup(null);
          setGroupMailboxMessages((previous) => {
            const next = { ...previous };
            delete next[existing.id];
            return next;
          });
          for (const savedContact of contacts.filter((item) =>
            item.groupConsentIds?.includes(existing.id),
          )) {
            const saved = await window.gpq.saveContact({
              ...savedContact,
              groupConsentIds: savedContact.groupConsentIds.filter(
                (id) => id !== existing.id,
              ),
            });
            setContacts((previous) => [
              ...previous.filter((item) => item.id !== saved.id),
              saved,
            ]);
          }
          toast(
            `Removed from ${existing.name}; its content key was destroyed locally`,
            'danger',
          );
          continue;
        }
        if (event.kind === 'group_key') {
          const existing = groups.find((item) => item.id === event.groupId);
          if (
            !existing ||
            existing.ownerFingerprint !== contact.fingerprint ||
            !identity?.fingerprint ||
            !event.memberFingerprints?.includes(identity.fingerprint)
          )
            continue;
          const incomingVersion = Number(event.keyVersion || 0);
          const currentVersion = Number(existing.mailboxKeyVersion || 1);
          if (incomingVersion < currentVersion) continue;
          if (incomingVersion > currentVersion) {
            const routingSecret =
              existing.mailboxRoutingSecret || existing.mailboxSecret;
            const mailbox = await window.gpq.createGroupMailboxIdentity({
              groupId: existing.id,
              groupSecret: event.groupSecret,
              groupRoutingSecret: routingSecret,
              localFingerprint: identity.fingerprint,
            });
            const allowed = new Set(event.memberFingerprints || []);
            const self = (existing.members || []).find(
              (member) => member.fingerprint === identity.fingerprint,
            );
            const members = [
              ...(existing.members || []).filter(
                (member) =>
                  member.fingerprint !== identity.fingerprint &&
                  allowed.has(member.fingerprint),
              ),
              {
                ...(self || {}),
                username: prefs.username,
                fingerprint: identity.fingerprint,
                approved: true,
                endpoints: localContactCard().endpoints,
                mailboxNostrPubkey: mailbox.nostrPubkey,
                mailboxMagnetDht: mailbox.magnetDht,
                addedAt: self?.addedAt || new Date().toISOString(),
              },
            ];
            const updated = await window.gpq.saveGroup({
              ...existing,
              mailboxSecret: mailbox.groupSecret,
              mailboxRoutingSecret: mailbox.groupRoutingSecret,
              mailboxTopic: mailbox.topic,
              mailboxKeyVersion: incomingVersion,
              rotationPendingFingerprints: [],
              removalPendingFingerprints: [],
              mailboxRotationId: '',
              rotationLastPublishedAt: '',
              lastKeyRotationAt: new Date().toISOString(),
              members,
            });
            setGroups((previous) => [
              ...previous.filter((item) => item.id !== updated.id),
              updated,
            ]);
            if (profileGroup?.id === updated.id) setProfileGroup(updated);
            setGroupMailboxMessages((previous) => ({
              ...previous,
              [updated.id]: [],
            }));
            toast(
              `${updated.name} rotated to encrypted mailbox key v${updated.mailboxKeyVersion}`,
              'success',
            );
          }
          try {
            await sendSystemEvent({
              kind: 'group_key_ack',
              groupId: existing.id,
              keyVersion: incomingVersion,
              expiresSeconds: 86400,
            });
          } catch (error) {
            toast(
              `The new group key is active, but its acknowledgement remains pending: ${error.message}`,
              'danger',
            );
          }
          continue;
        }
        visible.push(event);
      }
      return visible;
    },
    [
      contacts,
      groups,
      identity?.fingerprint,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.torOnly,
      prefs.username,
      profileGroup?.id,
      toast,
    ],
  );

  const syncDirectMailboxContact = useCallback(
    async (contact, quiet = false) => {
      if (
        !contact?.id ||
        !contact.fingerprint ||
        networkModeOf(prefs) === 'paused' ||
        mailboxSyncingContactsRef.current.has(contact.id)
      )
        return;
      const endpoints = contact.endpoints || {};
      if (
        !(
          endpoints.magnetDht ||
          (endpoints.nostrRelays?.length &&
            endpoints.nostrPubkey &&
            endpoints.rendezvousSecret)
        )
      )
        return;
      mailboxSyncingContactsRef.current.add(contact.id);
      if (!quiet)
        setDirectMailboxStatus({
          state: 'testing',
          detail: 'Synchronizing authenticated live mailbox…',
        });
      try {
        const result = await window.gpq.syncDirectMailbox({
          localFingerprint: identity?.fingerprint || '',
          remoteFingerprint: contact.fingerprint,
          endpoints,
          since: Math.floor((Date.now() - 30 * 24 * 60 * 60 * 1000) / 1000),
        });
        const visible = await applyDirectMailboxSystemEvents(
          contact,
          result.events,
        );
        await eraseMailboxFilesRemovedByEvents(
          directMailboxMessages[contact.id],
          visible,
        );
        setDirectMailboxMessages((previous) => ({
          ...previous,
          [contact.id]: applyMailboxEvents(
            previous[contact.id],
            visible,
            identity?.fingerprint || '',
          ),
        }));
        if (!quiet)
          setDirectMailboxStatus({
            state: 'ok',
            detail: `Synchronized ${result.events.length} live encrypted event(s)${result.errors?.length ? ` · ${result.errors.join(' · ')}` : ''}`,
          });
        return { ok: true, count: result.events.length, warnings: result.errors || [] };
      } catch (error) {
        if (!quiet)
          setDirectMailboxStatus({ state: 'failed', detail: error.message });
        return { ok: false, error: error.message || 'Mailbox check failed.' };
      } finally {
        mailboxSyncingContactsRef.current.delete(contact.id);
      }
    },
    [
      applyDirectMailboxSystemEvents,
      directMailboxMessages,
      identity?.fingerprint,
      prefs.networkMode,
      prefs.torOnly,
    ],
  );

  const publishDirectMailboxEvent = useCallback(
    async (contact, event) => {
      if (!contact?.fingerprint || !identity?.fingerprint)
        throw new Error('A verified saved connection is required');
      if (networkModeOf(prefs) === 'paused')
        throw new Error(
          'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.',
        );
      const transports =
        networkModeOf(prefs) === 'tor'
          ? ['nostr']
          : (prefs.nostrRelays || []).length
            ? ['nostr', 'dht']
            : ['dht'];
      if (networkModeOf(prefs) === 'tor' && !(prefs.nostrRelays || []).length)
        throw new Error(
          'Tor mailbox delivery needs at least one Nostr relay configured in Settings',
        );
      setDirectMailboxStatus({
        state: 'testing',
        detail: 'Publishing authenticated live mailbox event…',
      });
      const result = await window.gpq.publishDirectMailbox({
        localFingerprint: identity.fingerprint,
        targetFingerprint: contact.fingerprint,
        relays: prefs.nostrRelays || [],
        transports,
        event,
      });
      setDirectMailboxMessages((previous) => ({
        ...previous,
        [contact.id]: applyMailboxEvents(
          previous[contact.id],
          [{ ...result.event, direction: 'outgoing' }],
          identity.fingerprint,
        ),
      }));
      setDirectMailboxStatus({
        state: 'ok',
        detail: `Published through ${[result.nostr && 'Nostr', result.dht && 'DHT'].filter(Boolean).join(' + ')}${result.errors?.length ? ` · ${result.errors.join(' · ')}` : ''}`,
      });
      return result;
    },
    [
      identity?.fingerprint,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.torOnly,
    ],
  );

  const publishDirectSystemEvent = useCallback(
    async (targetFingerprint, event) => {
      if (!targetFingerprint || !identity?.fingerprint)
        throw new Error('A verified target identity is required');
      if (networkModeOf(prefs) === 'paused')
        throw new Error(
          'Networking is paused. Group-key distribution is queued until networking resumes.',
        );
      const transports =
        networkModeOf(prefs) === 'tor'
          ? ['nostr']
          : (prefs.nostrRelays || []).length
            ? ['nostr', 'dht']
            : ['dht'];
      if (networkModeOf(prefs) === 'tor' && !(prefs.nostrRelays || []).length)
        throw new Error(
          'Tor group-key delivery needs at least one Nostr relay configured in Settings',
        );
      return await window.gpq.publishDirectMailbox({
        localFingerprint: identity.fingerprint,
        targetFingerprint,
        relays: prefs.nostrRelays || [],
        transports,
        event,
      });
    },
    [
      identity?.fingerprint,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.torOnly,
    ],
  );

  const distributeGroupRoutes = useCallback(
    async (group, quiet = false) => {
      if (
        !group?.id ||
        group.ownerFingerprint !== identity?.fingerprint ||
        networkModeOf(prefs) === 'paused' ||
        !(group.routePendingFingerprints || []).length
      )
        return group;
      const members = (group.members || [])
        .filter(
          (member) =>
            member.approved &&
            member.fingerprint &&
            member.mailboxNostrPubkey &&
            member.mailboxMagnetDht,
        )
        .slice(0, 32)
        .map((member) => ({
          fingerprint: member.fingerprint,
          mailboxNostrPubkey: member.mailboxNostrPubkey,
          mailboxMagnetDht: member.mailboxMagnetDht,
        }));
      const approved = (group.members || []).filter(
        (member) => member.approved && member.fingerprint,
      );
      if (members.length !== approved.length) {
        if (!quiet)
          toast(
            'The route bundle remains queued until every approved member has authenticated Nostr and DHT publishers',
            'danger',
          );
        return group;
      }
      const bundleId = group.mailboxRouteBundleId || uuid();
      const lastPublished = Date.parse(group.routeLastPublishedAt || '');
      if (
        quiet &&
        Number.isFinite(lastPublished) &&
        Date.now() - lastPublished < 5 * 60 * 1000
      )
        return group;
      const failures = [];
      let published = 0;
      for (const fingerprint of group.routePendingFingerprints || []) {
        try {
          await publishDirectSystemEvent(fingerprint, {
            id: bundleId,
            kind: 'group_routes',
            groupId: group.id,
            keyVersion: Number(group.mailboxKeyVersion || 1),
            routeVersion: Number(group.mailboxRouteVersion || 1),
            bundleId,
            members,
            expiresSeconds: 86400,
          });
          published += 1;
        } catch (error) {
          failures.push(`${fingerprint.slice(0, 12)}: ${error.message}`);
        }
      }
      if (!published) {
        if (!quiet && failures.length)
          toast(
            `Group routes remain queued: ${failures.join(' · ')}`,
            'danger',
          );
        return group;
      }
      const updated = await window.gpq.saveGroup({
        ...group,
        mailboxRouteBundleId: bundleId,
        routeLastPublishedAt: new Date().toISOString(),
      });
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== updated.id),
        updated,
      ]);
      if (profileGroup?.id === updated.id) setProfileGroup(updated);
      if (!quiet)
        toast(
          failures.length
            ? `Published route bundle v${updated.mailboxRouteVersion}; ${failures.length} route error(s) will retry`
            : `Published route bundle v${updated.mailboxRouteVersion}; waiting for ${(updated.routePendingFingerprints || []).length} authenticated acknowledgement(s)`,
          failures.length ? 'danger' : 'success',
        );
      return updated;
    },
    [
      identity?.fingerprint,
      prefs.networkMode,
      prefs.torOnly,
      profileGroup?.id,
      publishDirectSystemEvent,
      toast,
    ],
  );

  const distributeGroupKeyRotation = useCallback(
    async (group, quiet = false) => {
      if (
        !group?.id ||
        group.ownerFingerprint !== identity?.fingerprint ||
        networkModeOf(prefs) === 'paused'
      )
        return group;
      const memberFingerprints = (group.members || [])
        .filter((member) => member.approved && member.fingerprint)
        .map((member) => member.fingerprint);
      const failures = [];
      const deliveredRemovals = [];
      let publishedRotations = 0;
      const lastPublished = Date.parse(group.rotationLastPublishedAt || '');
      const publishRotations =
        !quiet ||
        !Number.isFinite(lastPublished) ||
        Date.now() - lastPublished >= 5 * 60 * 1000;
      if (publishRotations) {
        for (const fingerprint of group.rotationPendingFingerprints || []) {
          try {
            await publishDirectSystemEvent(fingerprint, {
              id: group.mailboxRotationId,
              kind: 'group_key',
              groupId: group.id,
              groupSecret: group.mailboxSecret,
              keyVersion: group.mailboxKeyVersion,
              removedFingerprint: '',
              memberFingerprints,
              expiresSeconds: 86400,
            });
            publishedRotations += 1;
          } catch (error) {
            failures.push(`${fingerprint.slice(0, 12)}: ${error.message}`);
          }
        }
      }
      for (const fingerprint of group.removalPendingFingerprints || []) {
        try {
          await publishDirectSystemEvent(fingerprint, {
            kind: 'group_removed',
            groupId: group.id,
            keyVersion: group.mailboxKeyVersion,
            expiresSeconds: 86400,
          });
          deliveredRemovals.push(fingerprint);
        } catch (error) {
          failures.push(`${fingerprint.slice(0, 12)}: ${error.message}`);
        }
      }
      if (!publishedRotations && !deliveredRemovals.length) {
        if (!quiet && failures.length)
          toast(
            `Key rotation remains queued: ${failures.join(' · ')}`,
            'danger',
          );
        return group;
      }
      const updated = await window.gpq.saveGroup({
        ...group,
        rotationLastPublishedAt: publishedRotations
          ? new Date().toISOString()
          : group.rotationLastPublishedAt || '',
        removalPendingFingerprints: (
          group.removalPendingFingerprints || []
        ).filter((value) => !deliveredRemovals.includes(value)),
      });
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== updated.id),
        updated,
      ]);
      if (profileGroup?.id === updated.id) setProfileGroup(updated);
      if (!quiet)
        toast(
          failures.length
            ? `Published key v${updated.mailboxKeyVersion}; ${failures.length} route error(s) will retry`
            : `Published key v${updated.mailboxKeyVersion}; waiting for ${(updated.rotationPendingFingerprints || []).length} authenticated acknowledgement(s)`,
          failures.length ? 'danger' : 'success',
        );
      return updated;
    },
    [
      identity?.fingerprint,
      prefs.networkMode,
      prefs.torOnly,
      profileGroup?.id,
      publishDirectSystemEvent,
      toast,
    ],
  );

  const rotateGroupMailboxKey = useCallback(
    async (group, removedFingerprint = '') => {
      if (!group?.id || group.ownerFingerprint !== identity?.fingerprint)
        throw new Error('Only the verified group creator can rotate this key');
      if (networkModeOf(prefs) === 'paused')
        throw new Error(
          'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking before rotating the group key.',
        );
      const routingSecret = group.mailboxRoutingSecret || group.mailboxSecret;
      const mailbox = await window.gpq.createGroupMailboxIdentity({
        groupId: group.id,
        groupRoutingSecret: routingSecret,
        localFingerprint: identity.fingerprint,
      });
      const remaining = (group.members || []).filter(
        (member) => member.fingerprint !== removedFingerprint,
      );
      const self = remaining.find(
        (member) => member.fingerprint === identity.fingerprint,
      );
      const members = [
        ...remaining.filter(
          (member) => member.fingerprint !== identity.fingerprint,
        ),
        {
          ...(self || {}),
          username: prefs.username,
          fingerprint: identity.fingerprint,
          approved: true,
          endpoints: localContactCard().endpoints,
          mailboxNostrPubkey: mailbox.nostrPubkey,
          mailboxMagnetDht: mailbox.magnetDht,
          addedAt: self?.addedAt || new Date().toISOString(),
        },
      ];
      const pending = members
        .filter(
          (member) =>
            member.approved &&
            member.fingerprint &&
            member.fingerprint !== identity.fingerprint,
        )
        .map((member) => member.fingerprint);
      const updated = await window.gpq.saveGroup({
        ...group,
        mailboxSecret: mailbox.groupSecret,
        mailboxRoutingSecret: mailbox.groupRoutingSecret,
        mailboxTopic: mailbox.topic,
        mailboxKeyVersion: Number(group.mailboxKeyVersion || 1) + 1,
        mailboxRotationId: uuid(),
        rotationLastPublishedAt: '',
        lastKeyRotationAt: new Date().toISOString(),
        members,
        rotationPendingFingerprints: pending,
        removalPendingFingerprints: removedFingerprint
          ? [
              ...new Set([
                ...(group.removalPendingFingerprints || []),
                removedFingerprint,
              ]),
            ]
          : group.removalPendingFingerprints || [],
        mailboxRouteVersion: Number(group.mailboxRouteVersion || 1) + 1,
        mailboxRouteBundleId: uuid(),
        routePendingFingerprints: pending,
        routeLastPublishedAt: '',
      });
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== updated.id),
        updated,
      ]);
      if (profileGroup?.id === updated.id) setProfileGroup(updated);
      setGroupMailboxMessages((previous) => ({
        ...previous,
        [updated.id]: [],
      }));
      return await distributeGroupKeyRotation(updated);
    },
    [
      distributeGroupKeyRotation,
      identity?.fingerprint,
      prefs.networkMode,
      prefs.torOnly,
      prefs.username,
      profileGroup?.id,
    ],
  );

  const sendDirectMailboxMessage = async (contact) => {
    const text = sanitizeChatText(directMailboxDraft).trim();
    if (!text) return;
    try {
      await publishDirectMailboxEvent(contact, {
        kind: 'message',
        text,
        expiresSeconds: 900,
      });
      setDirectMailboxDraft('');
    } catch (error) {
      setDirectMailboxStatus({ state: 'failed', detail: error.message });
      toast(error.message, 'danger');
    }
  };

  const sendDirectMailboxFile = async (contact) => {
    const filePath = await window.gpq.selectFile();
    if (!filePath) return;
    try {
      await publishDirectMailboxEvent(contact, {
        kind: 'file',
        filePath,
        expiresSeconds: 900,
      });
    } catch (error) {
      setDirectMailboxStatus({ state: 'failed', detail: error.message });
      toast(error.message, 'danger');
    }
  };

  const deleteDirectMailboxEvent = async (contact, event) => {
    try {
      await publishDirectMailboxEvent(contact, {
        kind: 'delete',
        targetId: event.id,
        deleteKind: event.kind === 'file' ? 'file' : 'message',
        expiresSeconds: 900,
      });
      if (event.kind === 'file' && event.path)
        await window.gpq.deleteManagedFiles([event.path]);
      setDirectMailboxMessages((previous) => ({
        ...previous,
        [contact.id]: (previous[contact.id] || []).filter(
          (item) => item.id !== event.id,
        ),
      }));
    } catch (error) {
      toast(error.message, 'danger');
    }
  };
  return {
    applyDirectMailboxSystemEvents,
    syncDirectMailboxContact,
    publishDirectMailboxEvent,
    publishDirectSystemEvent,
    distributeGroupRoutes,
    distributeGroupKeyRotation,
    rotateGroupMailboxKey,
    sendDirectMailboxMessage,
    sendDirectMailboxFile,
    deleteDirectMailboxEvent,
  }
}
