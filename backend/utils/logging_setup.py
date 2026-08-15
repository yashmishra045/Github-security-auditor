import logging

def get_logger(log_filename: str) -> logging.Logger:
    logger = logging.getLogger(log_filename)
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        # Console Handler only (no file logging)
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        logger.addHandler(stream_handler)

    return logger
