# Insecure debug firewall rule for quick developer access (Demo 4)
resource "google_compute_firewall" "allow_all_debug" {
  name    = "allow-all-debug-access"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["8080", "22", "80"]
  }

  source_ranges = ["0.0.0.0/0"]
  description   = "Temporary debug access open to the internet"
}
