"""Root-only stable launcher; invoked by isolated Python in ExecCondition."""
import sys
sys.path.insert(0, "/etc/otkrytie/start-guard")
from start_guard import main
raise SystemExit(main())
