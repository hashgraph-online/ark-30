// Use npm's own semver implementation for the locally selected OSV entries.
const {createRequire} = require("node:module")
const fs = require("node:fs")
const semver = createRequire(process.argv[2])("semver")
const semverVersion = createRequire(process.argv[2])("semver/package.json").version

function inside(version, range) {
  if (!["SEMVER","ECOSYSTEM"].includes(range.type) || !range.events?.length) return null
  let open = false
  for (const event of range.events) {
    const keys = Object.keys(event)
    if (keys.length !== 1) return null
    const kind = keys[0], at = event[kind]
    if (kind === "introduced" && at === "0") { open = true; continue }
    if (!semver.valid(at)) return null
    if (kind === "introduced") {
      if (semver.gte(version, at)) open = true
    } else if (["fixed","limit","last_affected"].includes(kind)) {
      if (kind === "last_affected" ? semver.gt(version,at) : semver.gte(version,at)) open = false
    } else return null
  }
  return open
}
const affected = [], unresolved = [], reviewed = []
for (const row of JSON.parse(fs.readFileSync(0,"utf8"))) {
  const outcome = row.ranges.map(range => inside(row.version,range))
  const label = row.name + "@" + row.version + " " + row.id
  reviewed.push(label)
  if (row.listed || outcome.includes(true)) affected.push(label)
  else if (outcome.includes(null) || (!row.enumerated && !row.ranges.length)) unresolved.push(label)
}
console.log(JSON.stringify({semverVersion, reviewed, affected, unresolved}))
