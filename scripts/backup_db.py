"""
Database backup and recovery script for SSI Finances
Usage:
    python scripts/backup_db.py backup [--output-dir=BACKUP_DIR]
    python scripts/backup_db.py restore [--backup-file=BACKUP_FILE]
"""
import os
import sys
import subprocess
import shutil
from datetime import datetime
from pathlib import Path
import argparse

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

# Django settings
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

import django
django.setup()

from django.conf import settings


class DatabaseBackup:
    """Database backup and recovery manager"""
    
    def __init__(self):
        self.db_name = settings.DATABASES['default']['NAME']
        self.db_user = settings.DATABASES['default']['USER']
        self.db_password = settings.DATABASES['default']['PASSWORD']
        self.db_host = settings.DATABASES['default']['HOST']
        self.db_port = settings.DATABASES['default']['PORT']
        self.backup_dir = Path(settings.BASE_DIR) / 'backups'
        self.backup_dir.mkdir(exist_ok=True)
    
    def backup(self, output_dir=None):
        """Create a database backup"""
        if output_dir:
            backup_path = Path(output_dir)
            backup_path.mkdir(parents=True, exist_ok=True)
        else:
            backup_path = self.backup_dir
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_file = backup_path / f'backup_{timestamp}.sql'
        
        print(f"Creating backup: {backup_file}")
        
        # Use pg_dump for PostgreSQL or mysqldump for MySQL
        db_engine = settings.DATABASES['default']['ENGINE']
        
        if 'postgresql' in db_engine:
            cmd = [
                'pg_dump',
                f'--dbname=postgresql://{self.db_user}:{self.db_password}@{self.db_host}:{self.db_port}/{self.db_name}',
                '--no-owner',
                '--no-acl',
                '--file', str(backup_file)
            ]
        elif 'mysql' in db_engine:
            cmd = [
                'mysqldump',
                f'--user={self.db_user}',
                f'--password={self.db_password}',
                f'--host={self.db_host}',
                f'--port={self.db_port}',
                self.db_name,
                '--result-file', str(backup_file)
            ]
        else:
            # SQLite (default for development)
            db_path = settings.DATABASES['default']['NAME']
            if db_path == ':memory:':
                print("Cannot backup in-memory SQLite database")
                return False
            
            shutil.copy2(db_path, backup_file)
            print(f"Backup created successfully: {backup_file}")
            return True
        
        try:
            subprocess.run(cmd, check=True, capture_output=True)
            print(f"Backup created successfully: {backup_file}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"Backup failed: {e}")
            print(f"Error output: {e.stderr.decode()}")
            return False
    
    def restore(self, backup_file):
        """Restore database from backup"""
        backup_path = Path(backup_file)
        
        if not backup_path.exists():
            print(f"Backup file not found: {backup_file}")
            return False
        
        print(f"Restoring from: {backup_path}")
        
        db_engine = settings.DATABASES['default']['ENGINE']
        
        if 'postgresql' in db_engine:
            cmd = [
                'psql',
                f'--dbname=postgresql://{self.db_user}:{self.db_password}@{self.db_host}:{self.db_port}/{self.db_name}',
                '--file', str(backup_path)
            ]
        elif 'mysql' in db_engine:
            cmd = [
                'mysql',
                f'--user={self.db_user}',
                f'--password={self.db_password}',
                f'--host={self.db_host}',
                f'--port={self.db_port}',
                self.db_name,
                '--execute', f'SOURCE {backup_path}'
            ]
        else:
            # SQLite
            db_path = settings.DATABASES['default']['NAME']
            if db_path == ':memory:':
                print("Cannot restore to in-memory SQLite database")
                return False
            
            shutil.copy2(backup_path, db_path)
            print(f"Database restored successfully from: {backup_path}")
            return True
        
        try:
            subprocess.run(cmd, check=True, capture_output=True)
            print(f"Database restored successfully from: {backup_path}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"Restore failed: {e}")
            print(f"Error output: {e.stderr.decode()}")
            return False
    
    def list_backups(self):
        """List all available backups"""
        backups = sorted(self.backup_dir.glob('backup_*.sql'), reverse=True)
        
        if not backups:
            print("No backups found")
            return []
        
        print("Available backups:")
        for backup in backups:
            size = backup.stat().st_size / (1024 * 1024)  # Size in MB
            print(f"  - {backup.name} ({size:.2f} MB)")
        
        return backups
    
    def cleanup_old_backups(self, keep_days=7):
        """Remove backups older than specified days"""
        from datetime import timedelta
        
        cutoff_date = datetime.now() - timedelta(days=keep_days)
        removed = 0
        
        for backup in self.backup_dir.glob('backup_*.sql'):
            backup_time = datetime.fromtimestamp(backup.stat().st_mtime)
            if backup_time < cutoff_date:
                backup.unlink()
                removed += 1
                print(f"Removed old backup: {backup.name}")
        
        print(f"Cleanup complete. Removed {removed} old backups.")
        return removed


def main():
    parser = argparse.ArgumentParser(description='Database backup and recovery')
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Backup command
    backup_parser = subparsers.add_parser('backup', help='Create a database backup')
    backup_parser.add_argument('--output-dir', help='Output directory for backup')
    
    # Restore command
    restore_parser = subparsers.add_parser('restore', help='Restore database from backup')
    restore_parser.add_argument('--backup-file', required=True, help='Backup file to restore from')
    
    # List command
    subparsers.add_parser('list', help='List available backups')
    
    # Cleanup command
    cleanup_parser = subparsers.add_parser('cleanup', help='Remove old backups')
    cleanup_parser.add_argument('--keep-days', type=int, default=7, help='Days to keep backups')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    backup_manager = DatabaseBackup()
    
    if args.command == 'backup':
        success = backup_manager.backup(args.output_dir)
        sys.exit(0 if success else 1)
    elif args.command == 'restore':
        success = backup_manager.restore(args.backup_file)
        sys.exit(0 if success else 1)
    elif args.command == 'list':
        backup_manager.list_backups()
    elif args.command == 'cleanup':
        backup_manager.cleanup_old_backups(args.keep_days)


if __name__ == '__main__':
    main()
