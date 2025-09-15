"""
=============================================================================
 --- output Functions ---
This modules is used in several of my projects, but the exact functionality 
of debug, info, warning, error and console is modified from one project to
the next. 

The intention is to use the same source libraries in multiple projects while
having full control over the behavior of each output type.

=============================================================================
"""
from loguru import logger
import sys
import inspect
from common import lfs
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# LOGGING CONTROL
LOG_LEVEL = "INFO"
LOG_APP_FILE_FORMAT = "{time:YYYY-MM-DD--HH-mm-ss}_app.log"
CONSOLE_FORMAT       = "<green>{time:HH:mm:ss.SSS}</green> | <level>{level: <8}</level> | <level>{message}</level>"
LOG_APP_FORMAT       = "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>"
LOG_APP_FORMAT_DEBUG = "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>Line {line}</cyan> - <level>{message}</level>"



# -------------------------------------------------------------------------
def setup_loggers(loglevel, logfilepath=None):
    """Configure logging for the application"""

    log_file_location = None
    
    if not isinstance(loglevel, str):
        loglevel = LOG_LEVEL
    loglevel = loglevel.upper()
    if loglevel not in ["DEBUG", "INFO", "WARNING", "ERROR"]:
        loglevel = LOG_LEVEL

    if loglevel == "DEBUG":
        """to enable debug logging we have to remove and then re-add the logger"""
        logger.remove()
        logger.add(
            sys.stderr,
            format=CONSOLE_FORMAT,
            level=loglevel,
            colorize=True
        )
        debug("Debugging enabled.")
    
    # Handle logging argument
    if logfilepath is not None:
        # Convert relative path to absolute path
        import os
        if not os.path.isabs(logfilepath):
            logfilepath = os.path.abspath(logfilepath)
        
        # Ensure the directory exists and is viable
        if not lfs.chkdir(logfilepath, make_if_not_present=True):
            error(f"Cannot create or access log directory: {logfilepath}")
            return False

        # Generate the actual log filename with current timestamp
        from datetime import datetime
        timestamp = datetime.now().strftime("%Y-%m-%d--%H-%M-%S")
        actual_log_filename = f"{timestamp}_app.log"

        log_file_location = os.path.join(logfilepath, actual_log_filename)
        
        logger.add(log_file_location, format=LOG_APP_FORMAT, level=loglevel, enqueue=True)
        info(f"Logging to file: {log_file_location}")
        
    return log_file_location

# -----------------------------------------------------------------------------
def _has_logger_handlers():
    """Check if loguru has any handlers configured"""
    return len(logger._core.handlers) > 0

# -----------------------------------------------------------------------------
def _get_caller_info():
    """Get the module name and line number of the caller"""
    try:
        # Get the frame of the caller (2 levels up: _get_caller_info -> output_function -> actual_caller)
        frame = inspect.currentframe().f_back.f_back
        filename = frame.f_code.co_filename
        line_number = frame.f_lineno
        
        # Extract just the module name from the full path
        module_name = filename.split('/')[-1].replace('.py', '')
        
        return f"{module_name}:{line_number}"
    except:
        return "unknown:0"

# -----------------------------------------------------------------------------
def debug(content):
    """Debug Output"""
    content_list = to_strings(content)
    caller_info = _get_caller_info()
    
    for item in content_list:
        if _has_logger_handlers():
            logger.debug(f"[{caller_info}] {item}")
        # else:
        #     print(f"DEBUG [{caller_info}]: {item}", file=sys.stderr)

# -----------------------------------------------------------------------------
def console(content):
    """Info Output"""
    content_list = to_strings(content)
    for item in content_list:
        print(item)

# -----------------------------------------------------------------------------
def info(content):
    """Info Output"""
    content_list = to_strings(content)
    
    for item in content_list:
        if _has_logger_handlers():
            logger.info(item)
        else:
            print(item)

# -----------------------------------------------------------------------------
def warning(content):
    """WARNING Output"""
    content_list = to_strings(content)
    
    for item in content_list:
        if _has_logger_handlers():
            logger.warning(item)
        else:
            print(f"WARNING: {item}", file=sys.stderr)

# -----------------------------------------------------------------------------
def error(content):
    """ERROR Output"""
    content_list = to_strings(content)
    caller_info = _get_caller_info()

    for item in content_list:
        if _has_logger_handlers():
            logger.error(f"[{caller_info}] {item}")
        else:
            print(f"ERROR[{caller_info}]: {item}", file=sys.stderr)

# -----------------------------------------------------------------------------

def to_strings(content):
    """
    Convert to Strings
    -----------------------------------------------------------------------------
    Convert various data types to a list of strings for consistent output.
    Handles strings with line breaks by splitting them into separate strings.
    """
    
    def convert(item):
        if item is None:
            return ["None"]
        elif isinstance(item, str):
            # Handle strings with line breaks
            if '\n' in item:
                return item.split('\n')
            else:
                return [item]
        elif isinstance(item, dict):
            result = []
            for k, v in item.items():
                # Recursively convert values
                converted_values = convert(v)
                if len(converted_values) == 1:
                    result.append(f"{k}: {converted_values[0]}")
                else:
                    result.append(f"{k}:")
                    for val in converted_values:
                        result.append(f"  {val}")
            return result
        elif isinstance(item, (list, tuple)):
            result = []
            for elem in item:
                result.extend(convert(elem))
            return result
        else:
            # Handle any other data type by converting to string
            str_item = str(item)
            if '\n' in str_item:
                return str_item.split('\n')
            else:
                return [str_item]
    
    return convert(content)

# -----------------------------------------------------------------------------
