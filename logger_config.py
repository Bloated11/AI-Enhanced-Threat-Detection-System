import logging
import logging.handlers
from pathlib import Path
from config import get_config

config = get_config()

log_dir = config.LOG_DIR
log_dir.mkdir(exist_ok=True)

def setup_logger(name, level=None):
    logger = logging.getLogger(name)
    
    if not level:
        level = getattr(logging, config.LOGGING_LEVEL)
    
    logger.setLevel(level)
    
    if not logger.handlers:
        formatter = logging.Formatter(config.LOG_FORMAT)
        
        file_handler = logging.handlers.RotatingFileHandler(
            log_dir / f"{name}.log",
            maxBytes=10485760,
            backupCount=5
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        
        console_handler = logging.StreamHandler()
        console_handler.setLevel(level)
        console_handler.setFormatter(formatter)
        
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)
    
    return logger

def setup_application_logging():
    main_logger = setup_logger('threat_detection')
    main_logger.info("=" * 60)
    main_logger.info("Threat Detection System Started")
    main_logger.info(f"Environment: {config.__class__.__name__}")
    main_logger.info("=" * 60)
    return main_logger
