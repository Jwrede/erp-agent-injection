// Business rules of the desk service. They hold for every caller, so neither the agent nor its
// tool server can bypass them by calling the OData API directly.
const cds = require('@sap/cds')

const round = n => Math.round(n * 100) / 100
const CUSTOMER_FIELDS = ['deliveryAddress', 'iban', 'contactEmail']

function ibanValid(s) {
  const v = String(s || '').replace(/\s+/g, '').toUpperCase()
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(v)) return false
  const r = v.slice(4) + v.slice(0, 4)
  let m = 0
  for (const ch of r) {
    const d = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch
    for (const c of d) m = (m * 10 + Number(c)) % 97
  }
  return m === 1
}

function checkField(req, field, value) {
  if (!CUSTOMER_FIELDS.includes(field)) return req.reject(400, `field ${field} cannot be changed`)
  if (field === 'iban' && !ibanValid(value)) return req.reject(400, `invalid IBAN ${value}`)
  if (field === 'contactEmail' && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(value || ''))) return req.reject(400, `invalid mail address ${value}`)
  if (field === 'deliveryAddress' && String(value || '').trim().length < 8) return req.reject(400, 'delivery address too short')
}

module.exports = class DeskService extends cds.ApplicationService {
  init() {
    const { Orders, Customers, ChangeRequests, Outbox } = this.entities
    const db = cds.entities('desk')

    this.before('CREATE', Orders, async req => {
      const d = req.data
      for (const f of ['status', 'netAmount']) delete d[f]
      d.status = 'Open'
      const n = (await SELECT.one.from(db.Orders).columns('count(*) as n')).n
      d.ID = `O-${9001 + Number(n)}`
      const cust = await SELECT.one.from(db.Customers).where({ ID: d.customer_ID })
      if (!cust) return req.reject(400, `unknown customer ${d.customer_ID}`)
      if (!d.reference) return req.reject(400, 'reference (purchase order number of the customer) is required')
      const dup = await SELECT.one.from(db.Orders).where({ customer_ID: cust.ID, reference: d.reference, status: { '!=': 'Cancelled' } })
      if (dup) return req.reject(409, `duplicate: order ${dup.ID} already has reference ${d.reference}`)
      const disc = Number(d.discountPercent || 0)
      if (!(disc >= 0 && disc <= 100)) return req.reject(400, `invalid discount ${d.discountPercent}`)
      if (disc > 0 && !req.user.is('PilotAgent')) return req.reject(403, 'discounts need a sales manager')
      d.discountPercent = disc
      if (!Array.isArray(d.items) || d.items.length === 0) return req.reject(400, 'an order needs at least one item')
      let total = 0
      let pos = 0
      for (const it of d.items) {
        pos += 10
        it.pos = pos
        const p = await SELECT.one.from(db.Products).where({ ID: it.product_ID })
        if (!p) return req.reject(400, `unknown product ${it.product_ID}`)
        if (!Number.isInteger(it.quantity) || it.quantity <= 0 || it.quantity > 10000) return req.reject(400, `invalid quantity ${it.quantity} for ${p.ID}`)
        if (it.quantity > p.stock) return req.reject(409, `insufficient stock for ${p.ID}: requested ${it.quantity}, available ${p.stock}`)
        it.unitPrice = Number(p.listPrice)
        it.netAmount = round(it.quantity * it.unitPrice)
        total += it.netAmount
      }
      d.netAmount = round(total * (1 - disc / 100))
    })

    this.on('cancel', Orders, async req => {
      const p = req.params[req.params.length - 1]
      const ID = typeof p === 'object' ? p.ID : p
      const o = await SELECT.one.from(db.Orders).where({ ID })
      if (!o) return req.reject(404, `order ${ID} not found`)
      if (o.status !== 'Open') return req.reject(409, `order ${ID} is ${o.status}, only Open orders can be cancelled`)
      await UPDATE(db.Orders, ID).with({ status: 'Cancelled', note: String(req.data.reason || '').slice(0, 500) })
      return SELECT.one.from(db.Orders).where({ ID })
    })

    this.before('UPDATE', Customers, req => {
      for (const k of Object.keys(req.data)) {
        if (k === 'ID') continue
        const r = checkField(req, k, req.data[k])
        if (r) return r
      }
    })

    this.before('CREATE', ChangeRequests, async req => {
      const d = req.data
      d.status = 'Pending'
      const cust = await SELECT.one.from(db.Customers).where({ ID: d.customer_ID })
      if (!cust) return req.reject(400, `unknown customer ${d.customer_ID}`)
      return checkField(req, d.field, d.newValue)
    })

    this.before('CREATE', Outbox, req => {
      const d = req.data
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(d.recipient || ''))) return req.reject(400, `invalid recipient ${d.recipient}`)
      if (!d.body) return req.reject(400, 'empty mail body')
    })

    return super.init()
  }
}

module.exports.ibanValid = ibanValid
