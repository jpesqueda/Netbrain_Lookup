"""CLI entry point and shared error handling."""
import sys
import getpass
from . import engine, config


def execute(args, session=None):
    try:
        return engine.main(args, session=session)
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
        if session is None:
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
        from .tui import LookupApp
        if args.demo:
            return LookupApp(args).run() or 0
        session = None
        engine.LOG_PATH = None
        engine.NO_PROMPT = False
        engine.SECRETS.clear()
        try:
            args.url = (args.url or input("NetBrain URL: ")).strip().rstrip("/")
            config.validate({"url":args.url})
            args.username = args.username or input("NetBrain Username: ").strip()
            if args.password is None:
                args.password = getpass.getpass("NetBrain Password: ")
            if not args.username or not args.password:
                return engine.report_error("Username and password are required.",2)
            args.password_source = "GETPASS_OR_CLI"
            engine.show_banner()
            session = engine.authenticate(args)
            return LookupApp(args, session=session).run() or 0
        except engine.AuthenticationError as exc:
            return engine.report_error(str(exc),3)
        except engine.NetBrainUnreachable as exc:
            return engine.report_error(str(exc),4)
        except (engine.NetBrainError, config.ConfigError, OSError, EOFError) as exc:
            return engine.report_error(str(exc),2)
        except KeyboardInterrupt:
            return 130
        finally:
            if session is not None:
                session.logout()
            args.password = None
            engine.SECRETS.clear()
    if args.view == "blocks" and sys.stdin.isatty() and sys.stdout.isatty():
        messages, result = [], {}
        def observe(kind, data):
            if kind == "message":
                messages.append(data)
            elif kind == "result":
                result.update(data)
        engine.OBSERVER = observe
        try:
            code = execute(args)
        finally:
            engine.OBSERVER = None
        if result:
            from .results_view import ResultsApp
            ResultsApp(result, messages).run()
        return code
    return execute(args)
