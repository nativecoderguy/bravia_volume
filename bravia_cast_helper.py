#!/Users/osmanazam/TV hack/.venv/bin/python3
import pychromecast
import time
import sys
import threading

VOLUME_LIMIT = 12
POLL_INTERVAL = 1.0
DISPLAY_INTERVAL = 1.0

def main():
    print("[Cast] Starting Google Cast helper...")
    try:
        casts, browser = pychromecast.get_chromecasts()
    except Exception as e:
        print(f"[Cast] Error discovering casts: {e}", file=sys.stderr)
        sys.exit(1)

    targets = []
    for c in casts:
        # Give it a second to connect and get device info
        c.wait(1.0)
        make = c.cast_info.manufacturer or ''
        model = c.cast_info.model_name or ''
        name = c.name or ''
        # We only want Bravia TVs that Google Home sees
        if 'Sony' in make or 'BRAVIA' in model or 'BRAVIA' in name:
            targets.append(c)

    print(f"[Cast] Monitoring {len(targets)} BRAVIA Cast devices")
    
    poll_cycle = 0
    display_every = int(DISPLAY_INTERVAL / POLL_INTERVAL)

    try:
        while True:
            do_display = (poll_cycle % display_every == 0)
            for c in targets:
                # status is async updated by pychromecast's internal thread
                st = c.status
                if st and st.volume_level is not None:
                    vol = int(round(st.volume_level * 100))
                    
                    if do_display:
                        print(f"[i] {c.name} (Cast) volume = {vol}")
                        sys.stdout.flush()

                    if vol > VOLUME_LIMIT:
                        print(f"[!] {c.name} (Cast) volume={vol} > {VOLUME_LIMIT} -> setting to {VOLUME_LIMIT}")
                        sys.stdout.flush()
                        c.set_volume(VOLUME_LIMIT / 100.0)
            
            poll_cycle += 1
            time.sleep(POLL_INTERVAL)
    except KeyboardInterrupt:
        print("\n[Cast] Shutting down helper...")
        pychromecast.discovery.stop_discovery(browser)

if __name__ == "__main__":
    main()
