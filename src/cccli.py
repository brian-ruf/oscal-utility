"""
CyberCraft CLI (cccli)
A command line interface for converting and validating content expressed using the Open Security Controls Assessment Language (OSCAL)
"""
import sys
import io
import os
import zipfile
import asyncio
import platform
import argparse
import json
from typing import Optional
from loguru import logger
from output import *

from common.lfs import chkdir, getfile, putfile
from common.helper import convert_datetime_format
from common.network import check_internet_connection

# from oscal_class import oscal_support
from oscal_class.oscal_support_class import OSCAL_support, OSCAL_DEFAULT_XML_NAMESPACE, OSCAL_FORMATS, SUPPORT_DATABASE_DEFAULT_FILE, SUPPORT_DATABASE_DEFAULT_TYPE
from oscal_class.oscal_content_class import *

# Add function tracing for this script only
def trace_calls(frame, event, arg):
    """
    Trace function calls in this file.
    Requires sys.settrace(trace_calls) to be set.
    """
    if event == 'call':
        filename = frame.f_code.co_filename
        func_name = frame.f_code.co_name
        line_no = frame.f_lineno
        
        # Only trace functions in this specific file
        if filename.endswith('cccli.py'):
            info(f"TRACE: Calling {func_name}() at line {line_no}")
    return trace_calls

# Enable tracing
# sys.settrace(trace_calls)

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# APPLICATION LOCATION
APP_LOCATION = lfs.get_app_location()

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# LOGGING TO CONSOLE ONLY
# May be overridden by command line arguments
LOG_LEVEL = "DEBUG"  # Default log level: DEBUG, INFO, WARNING, ERROR
CONSOLE_FORMAT = "<level>{level: <8}</level> | <level>{message}</level>"

logger.remove()
logger.add(
    sys.stderr,
    format=CONSOLE_FORMAT,
    level=LOG_LEVEL,
    colorize=True
)

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# APPLICATION DEFAULTS
APP_NAME           = "cccli"
APP_TITLE          = "CyberCraft CLI (cccli)"
APP_VERSION        = "1.0.0"
APP_VERSION_DATE   = "2025-12-31"
APP_DESCRIPTION    = "A command line interface for manipulating and validating content expressed using the Open Security Controls Assessment Language (OSCAL)"
APP_EPILOG         = "CyberCraft CLI and the OSCAL Class are open source Python modules created by Ruf Risk LLC (https://RufRisk.com).\nCyberCraft CLI Repository: https://github.com/brian-ruf/cybercraft-cli\nPython OSCAL Class Repository: https://github.com/brian-ruf/oscal-class"
APP_FILE_ROOT      = "cccli" # for files and folders (prefer no spaces)
APP_CONFIG_FILE    = APP_FILE_ROOT + "_config.json"
OSCAL_SUPPORT_FILE = "support.oscal"
SUPPORTED_FILE_EXTENSIONS = ['xml', 'json', 'yaml', 'yml']
SUPPORTED_CONVERT_TO_FORMATS = ['XML', 'JSON', 'YAML']

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
def is_production():
    """
    Returns True if the application is running as a compiled executable.
    """
    status = False
    # PyInstaller
    if getattr(sys, 'frozen', False):
        status = True
    # Nuitka
    elif '__compiled__' in globals():
        status = True

    return status
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

class app_control:
    def __init__(self):
        self.status = True
        self.done = False
        self.logging     = False  # logging to an external file: True = Yes, False = No
        self.loglevel    = LOG_LEVEL
        self.debug       = False
        self.__production= is_production()
        self.appname     = APP_NAME
        self.apptitle    = APP_TITLE
        self.appversion  = APP_VERSION
        self.approotname = APP_FILE_ROOT # for files and folders
        self.args: Optional[argparse.Namespace] = None
        self.internet_available = check_internet_connection()
        self.support: Optional[oscal_support.OSCAL_support] = None
        self.content = None

        self.os = platform.system() # what OS are we running on? Expect ["Windows", "Linux", "Darwin" (Mac)]
        debug(f"Operating System: {self.os}")

        self.config = {}
        self.config["appname"] = APP_NAME
        self.config["apptitle"] = APP_TITLE
        self.config["appversion"] = APP_VERSION
        self.config["appversiondate"] = APP_VERSION_DATE

        self.config["location"] = {}
        self.config["location"]["application"] = {"data" : APP_LOCATION,                                                                 "label" : "Application Execution Location"}
        self.config["location"]["support"]     = {"data" : os.path.join(APP_LOCATION, "support"),                                        "label" : "OSCAL Support Location"}
        self.config["location"]["supportfile"] = {"data" : os.path.join(self.config["location"]["support"]["data"], OSCAL_SUPPORT_FILE), "label" : "OSCAL Support Module"}

        self.__backup_config_before_saving = False
        
    # -------------------------------------------------------------------------
    @classmethod
    def create(cls):
        debug("In app_control.create")
        self = cls()
        debug("Created app_control instance")
        self.status = self.startup()
        return self
    # -------------------------------------------------------------------------
    def __str__(self):
        label_width = 25
        # data_width = 79-label_width

        str_out = ""
        str_out += "-------------------------------------------------------------------------------\n"
        str_out += f"-- {self.appname} (Version {self.appversion}) Running on {self.os}]\n"
        str_out += "-------------------------------------------------------------------------------\n"
        str_out += "| SUPPORTED OSCAL VERSIONS\n|\n"
        if self.support is not None and len(self.support.versions) > 0: 
            # str_out += f"--    VERSION     RELEASED\n"
            for version in self.support.versions:
                released = convert_datetime_format(self.support.versions[version]["released"], include_time=False)
                # released = version["released"]
                str_out += f"| {version}  RELEASED {released}\n"
            str_out += "-------------------------------------------------------------------------------\n"
            str_out += "To check for and import for newer versions of OSCAL, run:\n"
            str_out += f"{self.appname} --update\n"
        else:
            str_out += "NONE!\nOn an Iternet-connected workstations, initialize with:\n"
            str_out += f"{self.appname} --update\n"
        str_out += "-------------------------------------------------------------------------------\n"
        str_out += f"{'LOCATION DETAILS':^{label_width}} | \n"
        for location in self.config["location"]:
            locaction_label = self.config["location"][location].get("label", "")
            location_data  = self.config["location"][location].get("data", "")
            str_out += f"{locaction_label[:label_width] :<{label_width}} | {location_data}\n"

        return str_out
    # -------------------------------------------------------------------------
    def __del__(self):
        """
        Performs any graceful cleanup activities.
        """

    # -------------------------------------------------------------------------
    def schema_validate(self):
        """
        Validate the OSCAL file identified in self.source_file_name
        """
        status = True
        # if self.content is not None:
        #     if self.content.validate():
        #         info(f"{self.source_file_name} is a valid OSCAL file.")
        #         status = True
        #     else:
        #         error(f"{self.source_file_name} is NOT a valid OSCAL file.")
        #         status = False
        # else:
        #     error("Cannot validate OSCAL files.")
        #     status = False

        return status
    # -------------------------------------------------------------------------
    def convert_to(self):
        """
        Convert the OSCAL file identified in self.source_file_name to the format
        specified in self.args.convert_to
        """
        status = True
        # if self.support is not None:
        #     target_format = self.args.convert_to.upper()
        #     if target_format in SUPPORTED_CONVERT_TO_FORMATS:
        #         status = self.support.convert(self.source_file_name, target_format, overwrite=self.args.overwrite)
        #         if status:
        #             info(f"Converted {self.source_file_name} to {target_format} format.")
        #         else:
        #             error(f"Failed to convert {self.source_file_name} to {target_format} format.")
        #     else:
        #         error(f"Unsupported conversion format: {self.args.convert_to}. Supported formats are: {', '.join(SUPPORTED_CONVERT_TO_FORMATS)}")
        #         status = False
        # else:
        #     error("Support module not initialized. Cannot convert OSCAL files.")
        #     status = False

        return status
    # ---------------------------------------------------------------------------
    def export_support_files(self):
        """
        Export the OSCAL support files to the folder specified in self.args.export_to
        """
        status = False

        if self.support is not None and self.args is not None:
            if self.args.export_to:
                export_folder = self.args.export_to
                if lfs.chkdir(export_folder, make_if_not_present=True):
                    info(f"Available OSCAL versions: {', '.join(self.support.versions)}")
                    info(f"Exporting OSCAL support files to {export_folder}")
                    status = self.support.export_support_files(export_folder)
                    if status:
                        info(f"Exported OSCAL support files to {export_folder}")
                    else:
                        error(f"Failed to export OSCAL support files to {export_folder}")
                else:
                    error(f"Cannot access or create export folder: {export_folder}")
                    status = False
            else:
                error("No export folder specified.")
                status = False
        else:
            error("Support module not initialized. Cannot export OSCAL support files.")
            status = False

        return status
    # ---------------------------------------------------------------------------
    def update(self):
        """
        Update the local OSCAl support modules and/or files.
        """
        status = False

        if self.support is not None and self.args is not None:
            debug(f"Update action requested. Support module is initialized.\nUpdate: {self.args.update}, Reinitialize: {self.args.reinitialize}")

            if self.args.update:
                info("Learning latest OSCAL version(s)")
                status = self.support.update("latest")
                if status:
                    info("Latest OSCAL versions learned.")
                    info(f"Updated support module at {self.config['location']['supportfile']['data']}")
                else:
                    error("Unable to learn all OSCAL versions.")
            elif self.args.reinitialize:
                info("Relearning all OSCAL version(s)")
                status = self.support.update("all")
                if status:
                    info("All OSCAL versions learned.")
                    info(f"Reinitialized support module at {self.config['location']['supportfile']['data']}")
                else:
                    error("Unable to reinitialize OSCAL versions.")
            else:
                error("No update action specified.")
                status = False
        else:
            error("Support module not initialized. Cannot learn OSCAL versions.")
            status = False

        return status
    # =========================================================================
    def startup(self):
        """
        Application startup tasks:
        - Handle command line arguments
        - Ensure key folders exist
        - Setup logging
        - Identify the "learned" OSCAL version(s)
        """
        debug("In app_control.startup")
        status = False

        # Check for command line arguments and handle generic operations (version, help, info, debug, logging)
        status = self.__startup_arguments() # Handle any passed command line arguments

        if status and self.args is not None:
            # Setup logging if requested
            if self.args.debug:
                debug("Enabling debug logging as per command line argument.")
                self.debug = True
                self.loglevel = "DEBUG"
                logger.remove()
                logger.add(
                    sys.stderr,
                    format=CONSOLE_FORMAT,
                    level=self.loglevel,
                    colorize=True
                )
                debug("Debugging enabled via command line argument.")

            if self.args.logging:
                debug("Enabling file logging as per command line argument.")
                self.logging = True
                log_file_path = os.path.join(APP_LOCATION, f"{self.approotname}.log")
                logger.add(
                    log_file_path,
                    format="{time} | {level} | {message}",
                    level=self.loglevel,
                    rotation="10 MB",
                    retention="10 days",
                    compression="zip"
                )
                info(f"Logging to file enabled via command line argument. Log file: {log_file_path}")


            if self.args.command is not None:

                match self.args.command:
                    case "convert":
                        debug("Handling CONVERT command")
                        status = self._handle_convert()
                    case "validate":
                        debug("Handling VALIDATE command")
                        status = self._handle_validate()
                    case "info":
                        debug("Handling INFO command")
                        status = self._handle_info()
                    case "support":
                        debug("Handling SUPPORT command")
                        status = self._handle_support()
                    case _:
                        error(f"Unknown command: {self.args.command}")
                        status = False

        return status

    # -------------------------------------------------------------------------
    def _handle_convert(self):
        """
        Handle the CONVERT subcommand actions. 
        1. Expand any pattern that may have been provided in source argument
        2. Ensure any/all source files exist and are a supported format
        3. If specified, ensure the output location exists or can be created
        4. Establish the output file base name
        5. Cycle through each source file and convert to each requested format
        6. Save converted file to specified output location and name 
        
        """
        debug("In app_control._handle_convert")
        status = False
        source_files = []
        len_source_files = 0
        output_location = ""
        output_basename = ""

        # 1. Expand source files from provided patterns
        for pattern in self.args.source:
            source_files.extend(self.__resolve_glob_pattern(pattern))
        
        if not source_files:
            error(f"No files found matching: {self.args.source}. Please check the location and access rights.")
            return False

        # 2. Setup source: Determine number of source files after pattern expansion
        len_source_files = len(source_files)
        if len_source_files == 1:
            debug("Single source file detected.")
        elif len_source_files > 1:
            debug(f"Multiple source files detected: {len_source_files} files.")
        else:
            error("No source files found after processing patterns.")
            return False

        # 3. Setup and verify destination
        if self.args.output_location:
            output_location = self.args.output_location
            debug(f"Output specified: {output_location}")

            if not chkdir(output_location, make_if_not_present=True):
                error(f"Could not find nor create output directory: {output_location}")
                return False
        else:
            output_location = os.path.dirname(source_files[0]) # default to source file location
            debug(f"No output specified. Using source file location: {output_location}")

        # 4. Establish output base name if specified
        if self.args.output_basename:
            if len_source_files == 1:
                output_basename = self.args.output_basename
            else:
                warning("--output-basename specified, but multiple source files detected. Ignoring --output-basename.")

        # 5. Cycle through each source file
        for src in source_files:
            debug(f"Working on: {src}")

            # If the file does not exist, skip to the next file
            if not lfs.chkfile(src):
                error(f"Unable to find {src}. Please check location and access rights.")
                continue # skip to next file

            # If the file exists, but the format is not supported, skip to the next file
            if src.split('.')[-1].lower() not in SUPPORTED_FILE_EXTENSIONS:
                error(f"Unsupported input format: {src}. Supported: {', '.join(SUPPORTED_FILE_EXTENSIONS)}")
                continue # skip to next file

            # If we get here, the source file exists and is a supported format
            debug(f"Source file {src} exists and is a supported format.")
        
            # setup OSCAL object
            temp_obj = OSCAL(filename=src, support_db_conn=self.config["location"]["supportfile"]["data"])
            if temp_obj is None:
                error(f"OSCAL Class was unable to handle {src}. Skipping.")
                continue

            # argparser already ensured only valid formats are allowed.
            for target_format in self.args.formats:
                debug(f"Converting {src} to {target_format} format.")

                if output_basename:
                    destination_file = os.path.join(output_location, f"{output_basename}.{target_format.lower()}")
                else:
                    destination_file = os.path.join(output_location, f"{os.path.splitext(os.path.basename(src))[0]}.{target_format.lower()}")

                # ensure the full path of the source file is not the same as the destination file
                if os.path.abspath(src) == os.path.abspath(destination_file):
                    error(f"Source file and destination file are the same: {src}. Skipping conversion to avoid overwriting source.")
                    continue

                logger.debug(f"OSCAL Object {temp_obj}")

                # temp_obj.convert(target_format, pretty_print=True)
                # temp_output = temp_obj.get_serialized_content()
                # if temp_output is None:
                #     error(f"Conversion of {src} to {target_format} failed. Skipping.")
                #     continue
                # if putfile(destination_file, temp_output, overwrite=self.args.overwrite):
                #     info(f"Converted {src} to {destination_file} in {target_format} format.")
                # else:
                #     error(f"Failed to write converted file to {destination_file}.")
                #     continue
            
            self.args.source_files = source_files



        return status

    # -------------------------------------------------------------------------
    def _handle_validate(self):
        """
        Handle the VALIDATE subcommand actions.
        1. For each source file, validate using the specified method
        """
        status = False

        source_files = self.__resolve_glob_pattern(self.args.source)
        if not source_files:
            error(f"No files found matching: {self.args.source}")
            status = False
        else:
            valid = True
            for src in source_files:
                if not lfs.chkfile(src):
                    error(f"Unable to find {src}. Please check location and access rights.")
                    valid = False
                elif src.split('.')[-1].lower() not in SUPPORTED_FILE_EXTENSIONS:
                    error(f"Unsupported input format: {src}. Supported: {', '.join(SUPPORTED_FILE_EXTENSIONS)}")
                    valid = False
            
            if valid:
                self.args.source_files = source_files
                status = True
            else:
                status = False

        return status

    # -------------------------------------------------------------------------
    def _handle_info(self):
        """
        Handle the INFO subcommand actions.
        """
        if not lfs.chkfile(self.args.source):
            error(f"Unable to find {self.args.source}. Please check location and access rights.")
            continue_processing = False
        elif self.args.source.split('.')[-1].lower() not in SUPPORTED_FILE_EXTENSIONS:
            error(f"Unsupported input format: {self.args.source}. Supported: {', '.join(SUPPORTED_FILE_EXTENSIONS)}")
            continue_processing = False
        else:
            continue_processing = True

    # -------------------------------------------------------------------------
    def _handle_support(self):
        """
        Hancle the SUPPORT subcommand actions.
        1. Initialize the support module if not already done
        2. Perform the requested action: update, reinitialize, list versions, export
        """
        debug("In app_control._handle_support")
        status = True
        if self.support is None:
            self.support = oscal_support.OSCAL_support.create(self.config["location"]["supportfile"]["data"])
            if self.support is None:
                error("Unable to initialize OSCAL support module.")
                status = False
            else:
                debug("OSCAL support module initialized.")

        # if both learn_oscal_all and learn_oscal_latest are passed, only handle learn_oscal_all
        if self.args.update:
            info(f"Updating the local OSCAL support module to the latest version(s). [{self.config['location']['supportfile']['data']}]")
            status = self.update()

        elif self.args.reinitialize:
            info(f"Clearing and repopulating the local OSCAL support module for all version(s). [{self.config['location']['supportfile']['data']}]")
            status = self.update()

        elif self.args.export_to:
            info(f"Exporting support files from the OSCAL support module to {self.args.export_to}")
            status = self.export_support_files()

        elif self.args.list_versions:
            debug("Listing versions available in the support module.")
            console(self.__str__())

        return status
   
    # -------------------------------------------------------------------------

    def __startup_arguments(self):
        """
        Get Runtime Arguments and Parameters using subcommand pattern.
        Subcommands: convert, validate, support, info
        """
        debug("In app_control.__startup_arguments")
        global LOG_LEVEL
        continue_processing = False
        
        # Main parser with global options
        parser = argparse.ArgumentParser(
            prog=APP_NAME,
            description=f"{APP_TITLE}\n{APP_DESCRIPTION}",
            add_help=False,
            epilog=APP_EPILOG,
            formatter_class=argparse.RawDescriptionHelpFormatter
        )
        
        # Global arguments (available to all subcommands)
        parser.add_argument("-h", "--help",     action="help",       default=argparse.SUPPRESS, help="Show this help message and exit.")
        parser.add_argument("-v", "--version",  action="version",    version=f"{APP_NAME} {APP_VERSION} ({APP_VERSION_DATE})", help="Report the application version and exit.")
        parser.add_argument("-d", "--debug",    dest="debug",        action="store_true", help="Run the application with debugging turned on.")
        parser.add_argument("-l", "--logging",  dest="logging",      action="store_true", help="Create a log file in the startup location.")
        
        # Subparsers
        subparsers = parser.add_subparsers(dest="command", title="commands", description="Available commands")
        
        # -------------------------------------------------------------------------
        # CONVERT subcommand
        # -------------------------------------------------------------------------
        epilog = "Convert will never overwrite the source file, even if --overwrite is specified.\n\n"
        epilog += "Examples:\n"
        epilog += "    Convert catalog.xml to catalog.json and catalog.yaml in the same directory\n"
        epilog += "        %(prog)s catalog.xml --to JSON YAML\n"
        epilog += "    Convert catalog.xml to out/MyCatalog.json and out/MyCatalog.yaml\n"
        epilog += "        %(prog)s catalog.xml --to JSON YAML --output-location out/ --output-basename MyCatalog\n"
        epilog += "    Convert catalog.xml to out/catalog.json\n"
        epilog += "        %(prog)s catalog.xml --to JSON --output-location out/\n"
        epilog += "    Convert all XML files in the current directory to *.json and *.yaml files in the same directory.\n"
        epilog += "        %(prog)s \"*.xml\" --to JSON YAML\n"
        epilog += "    Convert all XML files in the current directory to JSON and YAML, overwriting existing files.\n"
        epilog += "        %(prog)s \"*.xml\" --to JSON YAML --overwrite\n"
        convert_parser = subparsers.add_parser(
            "convert",
            help="Convert OSCAL content between formats (XML, JSON, YAML)",
            description="Convert one or more OSCAL files to different formats.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=epilog
        )
        convert_parser.add_argument(
            "source",
            nargs="+",
            help="Source OSCAL file(s). Supports glob patterns (e.g., '*.xml', 'catalogs/*.json')"
        )
        convert_parser.add_argument(
            "--to",
            dest="formats",
            nargs="+",
            choices=["XML", "JSON", "YAML"],
            required=True,
            metavar="FORMAT",
            help="Target format(s): %(choices)s. Can specify multiple."
        )
        convert_parser.add_argument(
            "--output-location",
            dest="output_location",
            metavar="PATH",
            help="Output location. If omitted, the source location is used."
        )
        convert_parser.add_argument(
            "--output-basename",
            dest="output_basename",
            metavar="BASENAME",
            help="Output basename. If omitted, the source basename is used. Only valid if a single source file is provided. Does not include file extension."
        )        
        convert_parser.add_argument(
            "--overwrite",
            dest="overwrite",
            action="store_true",
            help="Overwrite existing file(s) without prompting."
        )
        
        # -------------------------------------------------------------------------
        # VALIDATE subcommand
        # -------------------------------------------------------------------------
        epilog = "Examples:\n"
        epilog += "    %(prog)s ssp.json                       Validate using schema (default)\n"
        epilog += "    %(prog)s ssp.json -m metaschema         Validate using metaschema rules\n"
        epilog += "    %(prog)s \"*.xml\" --strict               Validate all XML files strictly"
        validate_parser = subparsers.add_parser(
            "validate",
            help="Validate OSCAL content against schema or metaschema",
            description="Validate one or more OSCAL files for correctness.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=epilog
        )
        validate_parser.add_argument(
            "source",
            nargs="+",
            help="Source OSCAL file(s). Supports glob patterns (e.g., '*.xml', 'catalogs/*.json')"
        )
        validate_parser.add_argument(
            "-m", "--method",
            dest="method",
            choices=["schema", "metaschema"],
            default="schema",
            help="Validation method: schema (default) or metaschema."
        )
        validate_parser.add_argument(
            "--strict",
            dest="strict",
            action="store_true",
            help="Enable strict validation (all metaschema constraints)."
        )
        
        # -------------------------------------------------------------------------
        # INFO subcommand
        # -------------------------------------------------------------------------
        epilog = "Examples:\n"
        epilog += "    %(prog)s catalog.xml                    Show info about catalog.xml\n"
        epilog += "    %(prog)s ssp.json --detailed            Show detailed information"
        info_parser = subparsers.add_parser(
            "info",
            help="Display information about an OSCAL file",
            description="Show detected format, model type, OSCAL version, and other metadata.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=epilog
        )
        info_parser.add_argument(
            "source",
            help="Source OSCAL file to inspect."
        )
        info_parser.add_argument(
            "--detailed",
            dest="detailed",
            action="store_true",
            help="Show detailed information including structure summary."
        )
        
        # -------------------------------------------------------------------------
        # SUPPORT subcommand
        # -------------------------------------------------------------------------
        epilog = "Examples:\n"
        epilog += "    %(prog)s --update                       Fetch latest OSCAL version\n"
        epilog += "    %(prog)s --reinitialize                 Clear and fetch all versions\n"
        epilog += "    %(prog)s --list                         Show available OSCAL versions\n"
        epilog += "    %(prog)s --export ./oscal-support/      Export support files to folder"
        support_parser = subparsers.add_parser(
            "support",
            help="Manage OSCAL support files (schemas, converters)",
            description="Acquire, update, and manage NIST OSCAL support files.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=epilog
        )
        support_group = support_parser.add_mutually_exclusive_group(required=True)
        support_group.add_argument(
            "--update",
            dest="update",
            action="store_true",
            help="Fetch and add the latest OSCAL version to the support module."
        )
        support_group.add_argument(
            "--reinitialize",
            dest="reinitialize",
            action="store_true",
            help="Clear and repopulate the support module with all OSCAL versions."
        )
        support_group.add_argument(
            "--list",
            dest="list_versions",
            action="store_true",
            help="List all available OSCAL versions in the support module."
        )
        support_group.add_argument(
            "--export",
            dest="export_to",
            metavar="FOLDER",
            help="Export OSCAL support files to the specified folder."
        )
        
        # -------------------------------------------------------------------------
        # Parse arguments
        # -------------------------------------------------------------------------
        debug(f"Command line arguments: {sys.argv} (Length: {len(sys.argv)})")
        
        if len(sys.argv) == 1:
            parser.print_help()
            continue_processing = False
        else:
            try:
                debug("Parsing command line arguments")
                self.args = parser.parse_args()
                debug(f"Parsed arguments: {self.args}")
                # Handle global debug/logging options first

                continue_processing = True
                # Route based on subcommand
                if self.args.command is None:
                    parser.print_help()
                    continue_processing = False
                
            except SystemExit as e:
                if e.code != 0:
                    # Don't print extra errors for help/version
                    pass
                continue_processing = False
            except Exception as e:
                error(f"Error parsing command line arguments: {e}")
                error(f"Run '{os.path.basename(sys.argv[0])} -h' for help.")
                continue_processing = False
        
        return continue_processing

    # -------------------------------------------------------------------------
    def __resolve_glob_pattern(self, pattern: str) -> list:
        """
        Resolve a glob pattern to a list of matching file paths.
        If the pattern contains no wildcards, returns the pattern as-is in a list.
        """
        import glob
        
        # Check if pattern contains glob wildcards
        if any(c in pattern for c in ['*', '?', '[', ']']):
            matches = glob.glob(pattern, recursive=True)
            # Sort for consistent ordering
            return sorted(matches)
        else:
            # Not a glob pattern, return as single-item list
            return [pattern]


        # =========================================================================
        
def main():
    app_instance = app_control.create()
    # console("back in main")
    exit_code = 1
    try:
        if app_instance.status:
            exit_code = 0
            # exit_code = cybercraft_gui.desktop_startup(app_instance)
            return exit_code
    except SystemExit:
        error("SystemExit exception caught. Exiting application.")
        pass

    # added this to handle exceptions
    # exit_code = cybercraft_gui.desktop_startup(app_instance)
    return exit_code

if __name__ == "__main__":
    try:
        debug("Starting application...")
        exit_code = main()
        debug(f"Application exited with code: {exit_code}")
        sys.exit(exit_code)
    except Exception as e:
        error(f"Fatal error: {e}")
        # if LOG_LEVEL == "DEBUG":
        #     logger.exception("Fatal error details:")
        logger.exception("Fatal error details:")

        sys.exit(1)

