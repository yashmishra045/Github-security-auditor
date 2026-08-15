# New audit control endpoints
@app.route('/audit-control/<action>/<audit_id>', methods=['POST'])
def audit_control(action, audit_id):
    try:
        if action == 'pause':
            success = audit_controller.pause_audit(audit_id)
        elif action == 'resume':
            success = audit_controller.resume_audit(audit_id)
        elif action == 'stop':
            success = audit_controller.stop_audit(audit_id)
        else:
            return jsonify({"status": "error", "message": "Invalid action"})
            
        return jsonify({
            "status": "success" if success else "error",
            "message": f"Audit {action} {'successful' if success else 'failed'}"
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route('/audit-status/<audit_id>', methods=['GET'])
def get_audit_status(audit_id):
    status = audit_controller.get_audit_status(audit_id)
    return jsonify(status)

@app.route('/audit-status', methods=['GET'])
def get_all_audit_statuses():
    statuses = audit_controller.get_all_audit_statuses()
    return jsonify(statuses)

# Socket.IO event handlers
@socketio.on('connect')
def handle_connect():
    print('Client connected to audit logs')
    emit('connected', {'message': 'Connected to audit logs'})

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected from audit logs')