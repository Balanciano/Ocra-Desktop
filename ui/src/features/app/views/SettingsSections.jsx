import React, { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import NavIcon from '../../../visuals/NavIcon.jsx';

const sections = [
  ['network', 'Network'], ['messaging', 'Messaging'], ['profile', 'Profile & files'],
  ['media', 'Voice & video'], ['privacy', 'Privacy'], ['appearance', 'Appearance'],
  ['updates', 'Updates'],
];

function searchableText(node) {
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(searchableText).join(' ');
  if (!React.isValidElement(node)) return '';
  // Input values (including passwords) are never indexed.
  return [searchableText(node.props.label), searchableText(node.props.hint), searchableText(node.props.children)].join(' ');
}

export default function SettingsSections({ children, navigationRequest }) {
  const prefix = useId();
  const [query, setQuery] = useState('');
  const [browsing, setBrowsing] = useState('network');
  const [searchTab, setSearchTab] = useState(null);
  const searchRef = useRef(null);
  const tabs = useRef({});
  const panels = useRef({});
  const positions = useRef({});
  const handledRequest = useRef(null);
  const cards = useMemo(() => React.Children.toArray(children).map(element => {
    const section = element.props['data-settings-section'];
    const title = sections.find(([id]) => id === section)?.[1] || '';
    return { element, section, text: `${title} ${searchableText(element)}`.normalize('NFKC').toLocaleLowerCase() };
  }), [children]);
  const normalized = query.normalize('NFKC').toLocaleLowerCase().trim();
  const terms = normalized.split(/\s+/).filter(Boolean);
  const matching = cards.filter(card => terms.every(term => card.text.includes(term)));
  const visible = sections.filter(([id]) => matching.some(card => card.section === id));
  const preferred = normalized ? searchTab || browsing : browsing;
  const active = visible.some(([id]) => id === preferred) ? preferred : visible[0]?.[0] || browsing;

  const select = id => {
    if (normalized) setSearchTab(id); else setBrowsing(id);
    requestAnimationFrame(() => tabs.current[id]?.scrollIntoView({ block: 'nearest', inline: 'nearest' }));
  };
  const changeQuery = value => { setQuery(value); setSearchTab(null); };
  const clear = () => { changeQuery(''); searchRef.current?.focus(); };
  useEffect(() => {
    if (!navigationRequest) return;
    changeQuery('');
    setBrowsing(sections.some(([id]) => id === navigationRequest.category) ? navigationRequest.category : 'network');
  }, [navigationRequest]);
  useLayoutEffect(() => {
    const panel = panels.current[active];
    if (panel) panel.scrollTop = normalized ? 0 : positions.current[active] || 0;
    tabs.current[active]?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    if (!navigationRequest || normalized || active !== navigationRequest.category || handledRequest.current === navigationRequest) return;
    handledRequest.current = navigationRequest;
    const targets = {
      'network-mode': '.network-mode-card',
      'tor-service': '.tor-settings-card',
      'nostr-relays': '#nostr-relays-settings'
    };
    const selector = targets[navigationRequest.target];
    const target = (selector && panel?.querySelector(selector)) || panel;
    if (target) {
      target.scrollIntoView({ block: 'nearest' });
      const heading = target.querySelector('h2, h3');
      if (heading) { heading.tabIndex = -1; heading.focus({ preventScroll: true }); }
      else target.focus({ preventScroll: true });
    }
  }, [active, normalized, navigationRequest]);

  const navigate = (event, id) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = visible.findIndex(([value]) => value === id);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? visible.length - 1 : (index + (event.key === 'ArrowRight' ? 1 : -1) + visible.length) % visible.length;
    const target = visible[next][0];
    select(target); tabs.current[target]?.focus({ preventScroll: true });
  };

  return <>
    <div className="settings-search-row"><div className="settings-search"><NavIcon name="search" /><input ref={searchRef} type="search" value={query} onChange={event => changeQuery(event.target.value)} placeholder="Find a setting" aria-label="Search settings" onKeyDown={event => { if (event.key === 'Escape' && query) { event.preventDefault(); event.stopPropagation(); clear(); } }} />{query && <button aria-label="Clear settings search" className="search-clear" onClick={clear}><NavIcon name="close" /></button>}</div><span role="status">{normalized ? `${matching.length} matching ${matching.length === 1 ? 'panel' : 'panels'}` : 'Search by name or feature'}</span></div>
    <div className="settings-tabs" role="tablist" aria-label="Settings categories" hidden={!visible.length}>
      {sections.map(([id, title]) => <button key={id} ref={element => { tabs.current[id] = element; }} role="tab" id={`${prefix}-tab-${id}`} aria-controls={`${prefix}-panel-${id}`} aria-selected={active === id} tabIndex={active === id ? 0 : -1} hidden={!visible.some(([value]) => value === id)} onClick={() => select(id)} onKeyDown={event => navigate(event, id)}>{title}</button>)}
    </div>
    <div className="settings-panels">
      {sections.map(([id]) => <section key={id} ref={element => { panels.current[id] = element; }} id={`${prefix}-panel-${id}`} role="tabpanel" data-section={id} className="settings-group" tabIndex={0} hidden={!visible.length || active !== id} aria-labelledby={`${prefix}-tab-${id}`} onScroll={event => { if (!normalized) positions.current[id] = event.currentTarget.scrollTop; }}>
        <div className="settings-grid">{cards.filter(card => card.section === id).map(card => React.cloneElement(card.element, { hidden: !matching.includes(card) }))}</div>
      </section>)}
      {!matching.length && <div className="settings-no-results" role="status"><NavIcon name="search" /><h2>No settings found</h2><p>Try a shorter term, such as “camera”, “Tor”, or “theme”.</p><button onClick={clear}>Clear search</button></div>}
    </div>
  </>;
}
