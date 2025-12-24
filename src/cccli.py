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

from common import lfs
from common import helper
from common import network

from oscal import oscal_support_class as oscal_support
from oscal import oscal_content_class as oscal_content
# from oscal_support import OSCAL_support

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
LOG_LEVEL = "INFO"  # Default log level: DEBUG, INFO, WARNING, ERROR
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
VALID_INPUT_FORMATS = ['xml', 'json', 'yaml', 'yml']
VALID_CONVERT_TO_FORMATS = ['XML', 'JSON', 'YAML']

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
        self.internet_available = network.check_internet_connection()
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
                released = helper.convert_datetime_format(self.support.versions[version]["released"], include_time=False)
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
        #     if target_format in VALID_CONVERT_TO_FORMATS:
        #         status = self.support.convert(self.source_file_name, target_format, overwrite=self.args.overwrite)
        #         if status:
        #             info(f"Converted {self.source_file_name} to {target_format} format.")
        #         else:
        #             error(f"Failed to convert {self.source_file_name} to {target_format} format.")
        #     else:
        #         error(f"Unsupported conversion format: {self.args.convert_to}. Supported formats are: {', '.join(VALID_CONVERT_TO_FORMATS)}")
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
        status = False

        # Check for command line arguments and handle generic operations (version, help, info, debug, logging)
        status = self.__startup_arguments() # Handle any passed command line arguments


        if status and self.args is not None and (self.args.update or self.args.reinitialize or self.args.export_to or self.args.list_versions):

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
                debug("Handling '--info' parameter.")
                console(self.__str__())
                # sys.exit(0)

        # if status and self.args is not None and (self.args.schema or self.args.convert_to):
        #     if self.args.filename:
        #         lfs.chkfile(self.args.filename)
        #         file_content = lfs.getfile(self.args.filename)
        #         if file_content != "":
        #             self.source_file_name = self.args.filename
        #             debug(f"Source file name set to: {self.source_file_name}")
                    
        #         self.content = oscal_content.OSCAL(self.source_file_name, file_content)
        #         if self.content is not None:

        #             if  self.args.schema:
        #                 info(f"Validating {self.source_file_name}")
        #                 warning("Validation is a future feature.")
        #                 self.schema_validate()

        #             elif  self.args.convert_to:
        #                 info(f"Converting {self.source_file_name} to {self.args.convert_to}")
        #                 warning("Conversion is a future feature.")
        #                 # self.convert_to()
        #         else:
        #             error(f"Unable to initialize {self.source_file_name}.")
        #             status = False

        return status
    
    # -------------------------------------------------------------------------
    # def __startup_arguments(self):
    #     """
    #     Get Runtime Arguments and Parameters
    #     - Handle general command line arguments (version, help, info, debug, logging)
    #     - Handling of function-specific arguments is managed in the startup method above.
    #     """
    #     global LOG_LEVEL
    #     continue_processing = False
    #     parser = argparse.ArgumentParser(
    #         prog=APP_NAME,
    #         description=f"{APP_TITLE}\n{APP_DESCRIPTION}",
    #         add_help=False,
    #         epilog=APP_EPILOG)
    #     parser.add_argument("-h",  '--help',            default=argparse.SUPPRESS, help='Show this help message and exit.',                  action="help")
    #     parser.add_argument("-v",  '--version',          dest="version",            help='Report the application version and exit.',          action="version", 
    #                     version=f"{APP_NAME} {APP_VERSION} ({APP_VERSION_DATE})")
    #     parser.add_argument("-i",  '--info',             dest="info",               help='Report the application configuration and exit.',    action="store_true")
    #     parser.add_argument("-l",  '--logging',          dest="logging",            help='Create a log file in the startup location.',        action="store_true")
    #     parser.add_argument("-d",  '--debug',            dest="debug",              help='Run the application with debugging turned on.',     action="store_true")



    #     parser.add_argument("-f",  '--file',             dest="source_filename",    help='OSCAL file to process.',                             metavar="FILENAME")
    #     parser.add_argument(       '--to',               dest="convert_to",         help='Convert the OSCAL file to the specified format (XML, JSON, YAML).', metavar=("FORMAT", "DESTINATION"))


    #     parser.add_argument("-r",  '--reinitialize',     dest="reinitialize",       help='Clear and repopulate the OSCAL support module.',    action="store_true")
    #     parser.add_argument("-u",  '--update',           dest="update",             help='Add any new OSCAL versions to the support module.', action="store_true")

    #     # parser.add_argument("source_filename",       nargs='?',                           help='Source OSCAL file.',                                  default=None)


    #     parser.add_argument("-v",  '--validate',     dest="validate",             help='Validate the OSCAL file.',   metavar="METHOD")
    #     # parser.add_argument("-vm",  '--validate-metaschema', dest="metaschema",         help='Validate the OSCAL file using the OSCAL schema.',   action="store_true")
    #     # parser.add_argument("-ox", '--output-xml',           dest="output_xml",         help='Output OSCAL content as XML.',                      metavar="XML_FILENAME")
    #     # parser.add_argument("-oj", '--output-json',          dest="output_json",        help='Output OSCAL content as JSON.',                     metavar="JSON_FILENAME")
    #     # parser.add_argument("-oy", '--output-yaml',          dest="output_yaml",        help='Output OSCAL content as YAML.',                     metavar="YAML_FILENAME")
    #     # parser.add_argument("-os", '--output-support',       dest="output_support",     help='Output OSCAL support files to folder.',                       metavar='FOLDER')

    #     parser.add_argument(         '--overwrite',        dest="overwrite",          help='Overwrite the target if it exists.',                action="store_true")


    #     # Check if no arguments were provided
    #     debug(f"Command line arguments: {sys.argv} (Length: {len(sys.argv)})")
    #     if len(sys.argv) == 1:
    #         parser.print_help()
    #         continue_processing = False
    #     else:
    #         try:
    #             self.args = parser.parse_args()

    #             if self.args.debug or self.args.logging:
    #                 if self.args.debug:
    #                     LOG_LEVEL = "DEBUG"
    #                     self.loglevel = "DEBUG"

    #                 log_filename = setup_loggers(self.loglevel, helper.iif(self.args.logging, ".", None))

    #                 if log_filename is not None: 
    #                     self.config["location"]["logs"] =  {"data" : log_filename, "label" : "Log File Location"}
    #                     console(f"Logging enabled. Log location set to: {self.config["location"]["logs"]["data"]}")
    #                     info(f"Running {self.apptitle} (Version {self.appversion})")
    #                     info(f"   with parameters: {sys.argv}")


    #             elif self.args.filename:
    #                 # check if the file exists
    #                 if not lfs.chkfile(self.args.filename):
    #                     error(f"Unable to find {self.args.filename}. Please check location and access rights.")
    #                     sys.exit(1)
    #                 else:
    #                     if self.args.filename.split('.')[-1].lower() not in VALID_INPUT_FORMATS:
    #                         error(f"Unsupported input file format: {self.args.filename}. Supported formats are: {', '.join(VALID_INPUT_FORMATS)}")
    #                         sys.exit(1)
    #                     debug(f"Source file name set to: {self.args.filename}")

    #             # *** Ensure parameter combinations make sense.***
    #             # update, reinitialize, and export_to must not have a filename
    #             # update or reinitialize cannot be used with convert_to or validate
    #             # validate requires a filename to validate
    #             # convert_to requires a filename to convert
    #             if self.args.update or self.args.reinitialize or self.args.export_to or self.args.info:
    #                 if self.args.filename:
    #                     error("When updating OSCAL support files, do not provide a filename.")
    #                     continue_processing = False
    #                 elif self.args.convert_to or self.args.schema:
    #                     error("When updating OSCAL support files, do not provide conversion or validation arguments.")
    #                     continue_processing = False
    #                 else:
    #                     if self.args.export_to:
    #                         # check if the folder exists
    #                         if not lfs.chkdir(self.args.export_to, make_if_not_present=True):
    #                             error(f"Unable to find {self.args.export_to}. Please check location and access rights.")
    #                             continue_processing = False
    #                         else:
    #                             continue_processing = True
    #                     continue_processing = True
                        
    #             elif self.args.schema:
    #                 if not self.args.filename:
    #                     error("When validating, must provide an OSCAL file to validate.")
    #                     continue_processing = False
    #                 elif self.args.convert_to:
    #                     error("Cannot both validate and convert an OSCAL file at the same time.")
    #                     continue_processing = False
    #                 else:
    #                     continue_processing = True
    #             elif self.args.convert_to:
    #                 if not self.args.filename:
    #                     error("When converting, must provide an OSCAL file to convert.")
    #                     continue_processing = False
    #                 else:
    #                     continue_processing = True
    #             else:
    #                 # No special arguments provided, just a filename to open
    #                 if self.args.filename:
    #                     warning("No operation specified. Viewing is a future feature.")
    #                     continue_processing = True
    #                 else:
    #                     error("No operation specified. Please provide arguments.")
    #                     continue_processing = False
    #         except SystemExit as e:
    #             # This catches argparse errors (unrecognized arguments, etc.)
    #             if e.code != 0:  # 0 means help/version was shown successfully
    #                 error("Unrecognized command line arguments detected.")
    #                 error(f"Run '{os.path.basename(sys.argv[0])} -h' for help.")                    
    #             continue_processing = False
    #         except Exception as e:
    #             error(f"Error parsing command line arguments: {e}")
    #             error(f"Run '{os.path.basename(sys.argv[0])} -h' for help.")                    
    #             continue_processing = False

    #     return continue_processing  

    def __startup_arguments(self):
        """
        Get Runtime Arguments and Parameters using subcommand pattern.
        Subcommands: convert, validate, support, info
        """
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
        convert_parser = subparsers.add_parser(
            "convert",
            help="Convert OSCAL content between formats (XML, JSON, YAML)",
            description="Convert one or more OSCAL files to different formats.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""Examples:
    %(prog)s catalog.xml --to json yaml       Convert to JSON and YAML (same directory)
    %(prog)s catalog.xml --to json -o out/    Convert to JSON, output to folder
    %(prog)s "*.xml" --to json                Convert all XML files to JSON
    %(prog)s catalog.xml --to json yaml -w    Convert and overwrite existing files"""
        )
        convert_parser.add_argument(
            "source",
            help="Source OSCAL file(s). Supports glob patterns (e.g., '*.xml', 'catalogs/*.json')"
        )
        convert_parser.add_argument(
            "--to",
            dest="formats",
            nargs="+",
            choices=["xml", "json", "yaml", "XML", "JSON", "YAML"],
            required=True,
            metavar="FORMAT",
            help="Target format(s): xml, json, yaml. Can specify multiple."
        )
        convert_parser.add_argument(
            "--output",
            dest="output",
            metavar="PATH",
            help="Output file or directory. If directory, uses source base name. If omitted, outputs to source location."
        )
        convert_parser.add_argument(
            "--overwrite",
            dest="overwrite",
            action="store_true",
            help="Overwrite existing files without prompting."
        )
        
        # -------------------------------------------------------------------------
        # VALIDATE subcommand
        # -------------------------------------------------------------------------
        validate_parser = subparsers.add_parser(
            "validate",
            help="Validate OSCAL content against schema or metaschema",
            description="Validate one or more OSCAL files for correctness.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""Examples:
    %(prog)s ssp.json                       Validate using schema (default)
    %(prog)s ssp.json -m metaschema         Validate using metaschema rules
    %(prog)s "*.xml" --strict               Validate all XML files strictly"""
        )
        validate_parser.add_argument(
            "source",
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
        info_parser = subparsers.add_parser(
            "info",
            help="Display information about an OSCAL file",
            description="Show detected format, model type, OSCAL version, and other metadata.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""Examples:
    %(prog)s catalog.xml                    Show info about catalog.xml
    %(prog)s ssp.json --detailed            Show detailed information"""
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
        support_parser = subparsers.add_parser(
            "support",
            help="Manage OSCAL support files (schemas, converters)",
            description="Acquire, update, and manage NIST OSCAL support files.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""Examples:
    %(prog)s --update                       Fetch latest OSCAL version
    %(prog)s --reinitialize                 Clear and fetch all versions
    %(prog)s --list                         Show available OSCAL versions
    %(prog)s --export ./oscal-support/      Export support files to folder"""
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
                self.args = parser.parse_args()
                
                # Handle global debug/logging options first
                if self.args.debug or self.args.logging:
                    if self.args.debug:
                        LOG_LEVEL = "DEBUG"
                        self.loglevel = "DEBUG"
                    
                    log_filename = setup_loggers(self.loglevel, helper.iif(self.args.logging, ".", None))
                    
                    if log_filename is not None:
                        self.config["location"]["logs"] = {"data": log_filename, "label": "Log File Location"}
                        console(f"Logging enabled. Log location set to: {self.config['location']['logs']['data']}")
                        info(f"Running {self.apptitle} (Version {self.appversion})")
                        info(f"   with parameters: {sys.argv}")
                
                # Route based on subcommand
                if self.args.command is None:
                    parser.print_help()
                    continue_processing = False
                
                elif self.args.command == "convert":
                    # Validate convert-specific arguments
                    source_files = self.__resolve_glob_pattern(self.args.source)
                    if not source_files:
                        error(f"No files found matching: {self.args.source}")
                        continue_processing = False
                    else:
                        # Validate all source files exist and have valid formats
                        valid = True
                        for src in source_files:
                            if not lfs.chkfile(src):
                                error(f"Unable to find {src}. Please check location and access rights.")
                                valid = False
                            elif src.split('.')[-1].lower() not in VALID_INPUT_FORMATS:
                                error(f"Unsupported input format: {src}. Supported: {', '.join(VALID_INPUT_FORMATS)}")
                                valid = False
                        
                        if valid:
                            # Normalize format choices to uppercase
                            self.args.formats = [f.upper() for f in self.args.formats]
                            
                            # Validate output path if specified
                            if self.args.output:
                                # If multiple sources or multiple formats, output must be a directory
                                if len(source_files) > 1 or len(self.args.formats) > 1:
                                    if not os.path.isdir(self.args.output) and os.path.exists(self.args.output):
                                        error("When converting multiple files or formats, --output must be a directory.")
                                        valid = False
                            
                            self.args.source_files = source_files
                            continue_processing = valid
                        else:
                            continue_processing = False
                
                elif self.args.command == "validate":
                    # Validate validate-specific arguments
                    source_files = self.__resolve_glob_pattern(self.args.source)
                    if not source_files:
                        error(f"No files found matching: {self.args.source}")
                        continue_processing = False
                    else:
                        valid = True
                        for src in source_files:
                            if not lfs.chkfile(src):
                                error(f"Unable to find {src}. Please check location and access rights.")
                                valid = False
                            elif src.split('.')[-1].lower() not in VALID_INPUT_FORMATS:
                                error(f"Unsupported input format: {src}. Supported: {', '.join(VALID_INPUT_FORMATS)}")
                                valid = False
                        
                        if valid:
                            self.args.source_files = source_files
                            continue_processing = True
                        else:
                            continue_processing = False
                
                elif self.args.command == "info":
                    # Validate info-specific arguments (single file only)
                    if not lfs.chkfile(self.args.source):
                        error(f"Unable to find {self.args.source}. Please check location and access rights.")
                        continue_processing = False
                    elif self.args.source.split('.')[-1].lower() not in VALID_INPUT_FORMATS:
                        error(f"Unsupported input format: {self.args.source}. Supported: {', '.join(VALID_INPUT_FORMATS)}")
                        continue_processing = False
                    else:
                        continue_processing = True
                
                elif self.args.command == "support":
                    # Validate support-specific arguments
                    if self.args.export_to:
                        if not lfs.chkdir(self.args.export_to, make_if_not_present=True):
                            error(f"Unable to access or create folder: {self.args.export_to}")
                            continue_processing = False
                        else:
                            continue_processing = True
                    else:
                        continue_processing = True
                
                else:
                    error(f"Unknown command: {self.args.command}")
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

