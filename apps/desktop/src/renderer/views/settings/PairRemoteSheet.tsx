import { useEffect, useState } from 'react'
import { formatCheckCode, parsePairingLink } from '@shared/direct'
import { Button, CardSection, Reveal, Spinner } from '../../components/Controls'
import { ModalHeader, Sheet } from '../../components/Overlay'
import { HStack, Spacer, VStack } from '../../components/Stack'
import { Text } from '../../components/Text'
import { useTr } from '../../lib/use-language'
import { useDirect } from '../../store/direct-attachments'

/** Sheet to pair directly with a remote `codync-host` over LAN or Tailscale using a `codync://pair` link (no SSH, no cloud account). */
export function PairRemoteSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const tr = useTr()
  const direct = useDirect()
  const [link, setLink] = useState('')
  const [addressOverride, setAddressOverride] = useState('')
  const [localError, setLocalError] = useState<string | null>(null)
  const pairing = direct.state.pairing

  const busy = pairing.kind === 'connecting' || pairing.kind === 'waitingApproval'
  const preview = link.trim() ? parsePairingLink(link, addressOverride) : null

  useEffect(() => {
    if (!open) {
      setLocalError(null)
    }
  }, [open])

  const close = () => {
    if (busy) direct.cancelPair()
    setLocalError(null)
    onClose()
  }

  const startPairing = async () => {
    setLocalError(null)
    const parsed = parsePairingLink(link, addressOverride)
    if (!parsed.ok) return setLocalError(parsed.message)
    const result = await direct.pair({ link, addressOverride: addressOverride.trim() || undefined })
    if (result.ok) {
      setLink('')
      setAddressOverride('')
      setLocalError(null)
      onClose()
    } else {
      setLocalError(result.message)
    }
  }

  const liveError = preview && !preview.ok && preview.reason === 'networkInvite' ? preview.message : null
  const errorMessage = localError ?? liveError ?? (pairing.kind === 'error' ? pairing.message : null)

  return (
    <Sheet open={open} onClose={close} width={480}>
      <VStack className="settings-ssh-editor" onKeyDown={(e) => e.key === 'Enter' && e.target instanceof HTMLInputElement && !busy && void startPairing()}>
        <ModalHeader icon="wifi" title={tr('Pair remote computer')} />
        <VStack gap={16} className="settings-ssh-editor-body">
          {pairing.kind === 'waitingApproval' ? (
            <CardSection>
              <VStack align="center" gap={12} style={{ padding: '12px 4px' }}>
                <Text size="callout" weight="medium">{tr('Approve on {name}').replaceAll('{name}', pairing.name)}</Text>
                <Text size="title" weight="semibold" mono className="selectable" style={{ letterSpacing: '0.14em' }}>
                  {formatCheckCode(pairing.checkCode)}
                </Text>
                <Text size="caption" tone="secondary" className="settings-centered">
                  {tr('Confirm this 6-digit code in Codync on the remote computer, or run `codync-host access approve {code}` there.').replaceAll('{code}', pairing.checkCode)}
                </Text>
                <HStack gap={8} align="center">
                  <Spinner size={14} />
                  <Text size="caption" tone="secondary">{tr('Waiting for approval…')}</Text>
                </HStack>
                <Button kind="secondary" onClick={close}>Cancel</Button>
              </VStack>
            </CardSection>
          ) : (
            <>
              <CardSection footer="Run `codync-host pair --json` on the remote computer and paste the full JSON output or `codync://pair` link.">
                <HStack gap={12} className="settings-row">
                  <Text tone="text">{tr('Pairing link or JSON')}</Text>
                  <input
                    className="settings-field"
                    aria-label={tr('Pairing link or JSON')}
                    placeholder={tr('codync://pair?v=3&... or pair --json')}
                    value={link}
                    disabled={busy}
                    spellCheck={false}
                    autoFocus
                    onChange={(e) => {
                      setLink(e.target.value)
                      setLocalError(null)
                    }}
                  />
                </HStack>
                <HStack gap={12} className="settings-row">
                  <Text tone="text">{tr('Address (optional)')}</Text>
                  <input
                    className="settings-field"
                    aria-label={tr('Address (optional)')}
                    placeholder="100.64.0.10:19222"
                    value={addressOverride}
                    disabled={busy}
                    spellCheck={false}
                    onChange={(e) => {
                      setAddressOverride(e.target.value)
                      setLocalError(null)
                    }}
                  />
                </HStack>
              </CardSection>

              <Reveal show={preview !== null && preview.ok}>
                {preview?.ok ? (
                  <CardSection>
                    <VStack gap={4}>
                      <Text size="callout" weight="medium">{preview.value.name}</Text>
                      <Text size="caption" tone="secondary" mono className="selectable">
                        {preview.value.urls.join(' · ')}
                      </Text>
                    </VStack>
                  </CardSection>
                ) : null}
              </Reveal>

              <Text size="caption" tone="secondary">
                {tr('Connects directly over end-to-end encrypted WebSocket (/channel) without SSH or a Codync account. The remote computer must not be claimed in a Codync account.')}
              </Text>

              <Reveal show={errorMessage !== null}>
                <Text size="caption" tone="danger">{errorMessage ? tr(errorMessage) : null}</Text>
              </Reveal>

              <HStack gap={8} align="center">
                <Spacer />
                <Button kind="secondary" onClick={close}>Cancel</Button>
                <Button onClick={() => void startPairing()} disabled={busy || !link.trim()}>
                  {busy ? tr('Connecting…') : tr('Pair')}
                </Button>
              </HStack>
            </>
          )}
        </VStack>
      </VStack>
    </Sheet>
  )
}
