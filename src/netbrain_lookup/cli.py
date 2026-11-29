"""CLI entry point and shared error handling."""
import sys
import getpass
from . import engine, config


def execute(args):
    try:
        return engine.main(args)
    except KeyboardInterrupt:
        return engine.report_error("Cancelled by user.", 130)
    except engine.AuthenticationError as exc:
        engine.log_event("ERROR", str(exc))
        return engine.report_error(str(exc), 3)
    except engine.NetBrainUnreachable as exc:
        engine.log_event("ERROR", str(exc))
        return engine.report_error("Unable to reach NetBrain server.", 4)
    except engine.NetBrainAPIError as exc:
        engine.log_event("ERROR", str(exc))
        return engine.report_error("NetBrain API request failed.", 5)
    except engine.NetBrainError as exc:
        return engine.report_error(str(exc), 2)
    except (OSError, EOFError, ValueError) as exc:
        engine.log_event("ERROR", type(exc).__name__)
        return engine.report_error("Input or file operation failed.", 2)
    except Exception as exc:
        engine.log_event("ERROR", type(exc).__name__)
        return engine.report_error(f"Unexpected error ({type(exc).__name__}).", 1)
    finally:
        args.password = None
        engine.SECRETS.clear()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = engine.parse_args(argv)
    if args.init_config or args.edit_config or args.show_config:
        try:
            if args.init_config:
                config.create(args.config_path)
                print(f"[+] Configuration created: {args.config_path}")
                print("[+] Edit the file before running a lookup.")
            elif args.edit_config:
                config.edit(args.config_path)
                print(f"[+] Configuration: {args.config_path}")
            else:
                import yaml
                values = {k: getattr(args, k, None) for k in config.DEFAULTS if k != "search_mode"}
                values["search_mode"] = "fast" if args.fast else "deep" if args.deep else "standard"
                print("Configuration:", "ignored (--no-config)" if args.no_config else args.config_path)
                print(yaml.safe_dump(values, sort_keys=False), end="")
            return 0
        except FileExistsError:
            print("[-] Configuration already exists. Use --edit-config.", file=sys.stderr)
            return 2
        except (OSError, config.ConfigError):
            print("[-] Unable to access configuration or open editor.", file=sys.stderr)
            return 2
    if args.demo or args.interactive or not argv:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("Interactive UI requires a terminal. Use CLI arguments instead.", file=sys.stderr)
            return 2
        if args.prompt_password:
            try:
                args.password = getpass.getpass("NetBrain Password: ")
            except (KeyboardInterrupt, EOFError):
                return 130
            if not args.password:
                print("Password is required.", file=sys.stderr)
                return 2
            args.password_source = "GETPASS"
        from .tui import LookupApp
        return LookupApp(args).run() or 0
    return execute(args)
