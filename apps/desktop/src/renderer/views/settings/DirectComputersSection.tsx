import { useState } from 'react'
import { normalizeDirectURLs, type DirectComputer } from '@shared/direct'
import { Button, CardSection, IconButton, Reveal } from '../../components/Controls'
import { Dialog, ModalHeader, Sheet } from '../../components/Overlay'
import { HStack, Spacer, VStack } from '../../components/Stack'
import { Text } from '../../components/Text'
import { useModel } from '../../lib/observable'
import { useTr } from '../../lib/use-language'
import { useApp } from '../../store/context'
import type { BotStore } from '../../store/bot-store'
import { useDirect } from '../../store/direct-attachments'
import { ComputerBadge } from '../ComputerBadge'
import { PairRemoteSheet } from './PairRemoteSheet'
import { SectionHeader, statusText } from './parts'

/** Paired remote hosts reached directly over LAN or Tailscale E2E `/channel` (no SSH, no cloud account). */
export function DirectComputersSection() {
  const tr = useTr()
  const app = useApp()
  const direct = useDirect()
  const [pairingOpen, setPairingOpen] = useState(false)
  const [editing, setEditing] = useState<DirectComputer | null>(null)
  const [removing, setRemoving] = useState<DirectComputer | null>(null)

  return (
    <div>
      <SectionHeader title="Direct connections">
        <IconButton title="Pair remote computer" icon="plus" onClick={() => setPairingOpen(true)} />
      </SectionHeader>
      <Reveal show={direct.state.computers.length === 0}>
        <Text as="div" size="callout" tone="secondary">
          {tr('Pair directly with a remote codync-host over Wi-Fi or Tailscale using end-to-end encryption — no SSH or Codync account required.')}
        </Text>
      </Reveal>
      {direct.state.computers.map((computer) => (
        <DirectComputerRow
          key={computer.id}
          computer={computer}
          store={app.store(computer.id) ?? null}
          onEdit={() => setEditing(computer)}
          onRemove={() => setRemoving(computer)}
          onReconnect={() => {
            direct.reconnect(computer.id)
            app.store(computer.id)?.restartStream()
          }}
        />
      ))}

      <PairRemoteSheet open={pairingOpen} onClose={() => setPairingOpen(false)} />
      <EditAddressesSheet computer={editing} onClose={() => setEditing(null)} />
      <Dialog
        open={removing !== null}
        title={tr('Remove {name}?').replaceAll('{name}', removing?.name ?? 'computer')}
        message={tr('Removes this direct pairing from this device. You can pair again later with a new pairing link.')}
        actions={removing ? [{ title: 'Remove', destructive: true, action: () => void direct.remove(removing.id) }] : []}
        onClose={() => setRemoving(null)}
      />
    </div>
  )
}

function DirectComputerRow({
  computer,
  store,
  onEdit,
  onRemove,
  onReconnect,
}: {
  computer: DirectComputer
  store: BotStore | null
  onEdit: () => void
  onRemove: () => void
  onReconnect: () => void
}) {
  const tr = useTr()
  const app = useApp()
  useModel(store)
  const status = store ? statusText(store) : 'Connecting…'
  const problem = store ? store.connection.kind === 'offline' || store.connection.kind === 'unauthorized' : false
  const addressLine = computer.urls.join(' · ')
  return (
    <div className="settings-card settings-appear">
      <div className="settings-row">
        <ComputerBadge computer={{ id: computer.id, name: computer.name, signKey: computer.signKey, urls: computer.urls, device: computer.device ?? null }} size={22} />
        <VStack grow className="settings-stack">
          <Text size="callout" weight="medium">{store?.hostName ?? computer.name}</Text>
          <Text size="caption" tone={problem ? 'attention' : 'secondary'}>
            {`${tr('Direct E2E')} · ${tr(status)}`}
          </Text>
          {addressLine ? (
            <Text size="caption" tone="tertiary" mono truncate className="selectable">
              {addressLine}
            </Text>
          ) : null}
        </VStack>
        {store?.screen ? (
          <IconButton title="Screen" icon="display" disabled={!app.canOpenScreen(store)} onClick={() => app.openScreen(computer.id)} />
        ) : null}
        <IconButton title="Reconnect" icon="arrow.clockwise" onClick={onReconnect} />
        <IconButton title="Edit addresses" icon="pencil" onClick={onEdit} />
        <IconButton title="Remove" icon="trash" onClick={onRemove} />
      </div>
    </div>
  )
}

function EditAddressesSheet({ computer, onClose }: { computer: DirectComputer | null; onClose: () => void }) {
  const tr = useTr()
  const direct = useDirect()
  const [text, setText] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [lastId, setLastId] = useState<string | null>(null)

  if (computer && computer.id !== lastId) {
    setLastId(computer.id)
    setText(computer.urls.join(', '))
    setError(null)
  } else if (!computer && lastId !== null) {
    setLastId(null)
  }

  const save = async () => {
    if (!computer) return
    const urls = normalizeDirectURLs(text.split(/[,\n]+/))
    if (urls.length === 0) return setError(tr('Enter at least one valid host:port or http(s):// URL.'))
    await direct.updateUrls(computer.id, urls)
    onClose()
  }

  return (
    <Sheet open={computer !== null} onClose={onClose} width={460}>
      <VStack className="settings-ssh-editor" onKeyDown={(e) => e.key === 'Enter' && e.target instanceof HTMLInputElement && void save()}>
        <ModalHeader icon="wifi" title={tr('Direct addresses')} trailing={<IconButton title="Save" icon="checkmark" onClick={() => void save()} />} />
        <VStack gap={16} className="settings-ssh-editor-body">
          <CardSection footer="Comma-separated LAN or Tailscale addresses (e.g. http://192.168.1.10:19222, http://100.64.0.10:19222).">
            <HStack gap={12} className="settings-row">
              <Text tone="text">{tr('Addresses')}</Text>
              <input
                className="settings-field"
                aria-label={tr('Addresses')}
                placeholder="100.64.0.10:19222"
                value={text}
                spellCheck={false}
                autoFocus
                onChange={(e) => {
                  setText(e.target.value)
                  setError(null)
                }}
              />
            </HStack>
          </CardSection>
          <Reveal show={error !== null}>
            <Text size="caption" tone="danger">{error}</Text>
          </Reveal>
          <HStack gap={8}>
            <Spacer />
            <Button kind="secondary" onClick={onClose}>Cancel</Button>
            <Button onClick={() => void save()}>Save</Button>
          </HStack>
        </VStack>
      </VStack>
    </Sheet>
  )
}
