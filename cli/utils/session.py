"""
Session management for saving and loading scan results.
"""

import json
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional


class SessionManager:
    """Manages saving and loading scan sessions."""

    def __init__(self, session_dir: Optional[str] = None):
        """Initialize session manager."""
        if session_dir:
            self.session_dir = Path(session_dir)
        else:
            # Default to ~/.neutron/sessions
            self.session_dir = Path.home() / ".neutron" / "sessions"

        self.session_dir.mkdir(parents=True, exist_ok=True)

    def save_session(self, name: str, data: Dict) -> Path:
        """
        Save a scan session.

        Args:
            name: Session name
            data: Session data dict

        Returns:
            Path to saved session file
        """
        # Add timestamp if not present
        if 'timestamp' not in data:
            data['timestamp'] = datetime.now().timestamp()

        # Create filename
        session_file = self.session_dir / f"{name}.json"

        # Save to file
        with open(session_file, 'w') as f:
            json.dump(data, f, indent=2)

        # Update latest link
        latest_link = self.session_dir / "latest.json"
        if latest_link.exists():
            latest_link.unlink()

        # Copy to latest
        with open(latest_link, 'w') as f:
            json.dump(data, f, indent=2)

        return session_file

    def load_session(self, name: str) -> Optional[Dict]:
        """
        Load a scan session by name.

        Args:
            name: Session name

        Returns:
            Session data dict or None if not found
        """
        session_file = self.session_dir / f"{name}.json"

        if not session_file.exists():
            return None

        with open(session_file, 'r') as f:
            return json.load(f)

    def load_latest(self) -> Optional[Dict]:
        """
        Load the most recent scan session.

        Returns:
            Session data dict or None if no sessions exist
        """
        latest_link = self.session_dir / "latest.json"

        if not latest_link.exists():
            return None

        with open(latest_link, 'r') as f:
            return json.load(f)

    def list_sessions(self) -> List[Dict]:
        """
        List all saved sessions.

        Returns:
            List of session info dicts
        """
        sessions = []

        for session_file in self.session_dir.glob("*.json"):
            if session_file.name == "latest.json":
                continue

            try:
                with open(session_file, 'r') as f:
                    data = json.load(f)

                # Extract summary info
                result = data.get('result', {})
                findings = result.get('findings', [])

                sessions.append({
                    'name': session_file.stem,
                    'target': data.get('target', 'unknown'),
                    'type': data.get('type', 'unknown'),
                    'date': datetime.fromtimestamp(
                        data.get('timestamp', 0)
                    ).strftime('%Y-%m-%d %H:%M'),
                    'findings': len(findings)
                })
            except Exception:
                continue

        # Sort by timestamp (newest first)
        sessions.sort(key=lambda x: x['date'], reverse=True)

        return sessions

    def delete_session(self, name: str) -> bool:
        """
        Delete a saved session.

        Args:
            name: Session name

        Returns:
            True if deleted, False if not found
        """
        session_file = self.session_dir / f"{name}.json"

        if not session_file.exists():
            return False

        session_file.unlink()
        return True

    def clear_all(self) -> int:
        """
        Delete all saved sessions.

        Returns:
            Number of sessions deleted
        """
        count = 0
        for session_file in self.session_dir.glob("*.json"):
            session_file.unlink()
            count += 1
        return count
