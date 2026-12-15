import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, DataTable, Dialog, EmptyState, ErrorState, MutationError, StatusBadge, type Column } from '../../components/ui'
import { ZoneHeader } from '../../components/TimeZoneToggle'
import { operatorApi, type SelfHostedFeedbackItem } from '../../data/operator'
import { shortDateTimeZoned } from '../../lib/format'

const columns: Column<SelfHostedFeedbackItem>[] = [
  { key: 'ticket', label: 'Ticket', width: 176, card: 'inline', render: row => <code>{row.ticketId ?? row.id}</code> },
  { key: 'filedBy', label: 'Filed by', width: '24%', card: 'line', render: row => <span className="op-cell" title={row.filedBy ?? row.credentialId}>{row.filedBy ?? row.credentialId}</span> },
  { key: 'subject', label: 'Report', card: 'title', render: row => <span className="op-cell" title={row.subject ?? row.message}>{row.subject ?? row.message}</span> },
  { key: 'status', label: 'Status', width: 112, card: 'aside', render: row => <StatusBadge status={row.resolvedAt ? 'Resolved' : 'Open'} tone={row.resolvedAt ? 'neutral' : 'warning'} /> },
  { key: 'createdAt', label: <ZoneHeader prefix="Created" />, width: 168, align: 'right', card: 'field', render: row => shortDateTimeZoned(row.createdAt) },
]

export function SelfHostedFeedbackView() {
  const client = useQueryClient()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const query = useQuery({
    queryKey: ['operator', 'self-hosted-feedback'],
    queryFn: ({ signal }) => operatorApi.selfHostedFeedback(signal),
    staleTime: 10_000,
    refetchInterval: current => current.state.status === 'error' ? false : 30_000,
    refetchIntervalInBackground: false,
  })
  const resolve = useMutation({
    mutationFn: (input: { id: string; resolved: boolean }) => operatorApi.resolveSelfHostedFeedback(input.id, input.resolved),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['operator', 'self-hosted-feedback'] }),
  })
  const selected = query.data?.find(item => item.id === selectedId) ?? null
  if (query.isError && !query.data) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />
  return <>
    {query.isError && query.data && <ErrorState error={query.error} onRetry={() => void query.refetch()} />}
    <DataTable
      loading={query.isPending}
      skeletonRows={6}
      rows={query.data ?? []}
      rowKey={row => row.id}
      onRowClick={row => { resolve.reset(); setSelectedId(row.id) }}
      columns={columns}
      empty={<EmptyState title="No feedback tickets yet" description="Reports filed by agents via POST /v1/feedback or MCP sendFeedback appear here." />}
    />
    <Dialog
      open={selected !== null}
      onOpenChange={open => { if (!open && !resolve.isPending) setSelectedId(null) }}
      title={selected?.ticketId ? `Ticket ${selected.ticketId}` : 'Feedback ticket'}
      footer={selected && <>
        <Button disabled={resolve.isPending} onClick={() => setSelectedId(null)}>Close</Button>
        <Button
          variant="primary"
          loading={resolve.isPending}
          onClick={() => void resolve.mutateAsync({ id: selected.id, resolved: !selected.resolvedAt }).catch(() => {})}
        >
          {selected.resolvedAt ? 'Reopen' : 'Mark resolved'}
        </Button>
      </>}
    >
      {selected && <div className="stack">
        <MutationError error={resolve.error} />
        <dl className="settings-facts">
          <div><dt>Ticket ID</dt><dd><code>{selected.ticketId ?? selected.id}</code></dd></div>
          <div><dt>Status</dt><dd><StatusBadge status={selected.resolvedAt ? 'Resolved' : 'Open'} tone={selected.resolvedAt ? 'neutral' : 'warning'} /></dd></div>
          <div><dt>Filed by</dt><dd>{selected.filedBy ?? selected.credentialId}</dd></div>
          {selected.operation && <div><dt>Operation</dt><dd><code>{selected.operation}</code></dd></div>}
          {selected.requestId && <div><dt>Request ID</dt><dd><code>{selected.requestId}</code></dd></div>}
          <div><dt>Created</dt><dd>{shortDateTimeZoned(selected.createdAt)}</dd></div>
        </dl>
        <div className="stack">
          <span className="muted">Untrusted agent-submitted text</span>
          <div className="op-feedback-body">{selected.message}</div>
        </div>
        {selected.note && <Alert tone="info">{selected.note}</Alert>}
      </div>}
    </Dialog>
  </>
}
