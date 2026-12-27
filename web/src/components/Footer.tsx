export default function Footer() {
  return (
    <footer className="border-t border-border bg-card px-6 py-3">
      <div className="flex items-center justify-between text-sm text-muted-foreground">
        <div className="flex items-center gap-4">
          <span>Vigie, a web interface for CrowdSec (not affiliated with CrowdSec)</span>
        </div>
        <div className="flex items-center gap-4">
          <span>&copy; {new Date().getFullYear()} HHF Technology (original author)</span>
        </div>
      </div>
    </footer>
  )
}
